"""Tests des règles de sécurité de CyberLab (Étudiant A)."""

from decimal import Decimal
from pathlib import Path
from types import MappingProxyType
import sys
import tempfile
import unittest

RACINE = Path(__file__).resolve().parent.parent
# Chemin de confiance : le dossier src/ du projet (aucun module de src/ ne porte
# le nom d'un module standard). Aucun chemin externe n'est ajouté (CM1 p. 37).
sys.path.insert(0, str(RACINE / "src"))

import cyberlab  # noqa: E402


class TestCyberLabSecurite(unittest.TestCase):

    def setUp(self):
        self.alice = cyberlab.authentifier("alice", "DEMO-ALICE-001")
        self.bob = cyberlab.authentifier("bob", "DEMO-BOB-002")

    def _fichier(self, contenu: str) -> Path:
        dossier = tempfile.TemporaryDirectory()
        self.addCleanup(dossier.cleanup)
        chemin = Path(dossier.name) / "essai.log"
        chemin.write_text(contenu, encoding="utf-8")
        return chemin

    def test_structures_immuables(self):
        with self.assertRaises(TypeError):
            cyberlab.UTILISATEURS["alice"] = {}
        with self.assertRaises(TypeError):
            cyberlab.UTILISATEURS["bob"]["role"] = "ADMIN"
        with self.assertRaises(AttributeError):
            cyberlab.PERMISSIONS["LECTEUR"].add("supprimer")

    def test_refus_par_defaut(self):
        self.assertTrue(cyberlab.autoriser_action(self.alice, "supprimer"))
        self.assertFalse(cyberlab.autoriser_action(self.bob, "supprimer"))
        self.assertFalse(cyberlab.autoriser_action(self.alice, "inconnue"))
        self.assertFalse(cyberlab.autoriser_action(self.alice, ["lire"]))
        self.assertFalse(cyberlab.autoriser_action(None, "lire"))

    def test_echec_authentification(self):
        for nom, jeton in [("alice", "FAUX"), ("inconnu", "DEMO-ALICE-001"),
                           (["alice"], "x"), ("alice", None),
                           ("alice", "x" * 10_000)]:
            self.assertIsNone(cyberlab.authentifier(nom, jeton))

    def test_jeton_non_ascii_refuse_sans_exception(self):
        self.assertFalse(cyberlab.verifier_jeton("alice", "é"))
        self.assertFalse(cyberlab.verifier_jeton("alice", "\ud800"))
        self.assertTrue(cyberlab.verifier_jeton("alice", "DEMO-ALICE-001"))

    def test_session_forgee_refusee(self):
        # Le rôle est relu dans UTILISATEURS : celui de la session est ignoré.
        fausses = [
            {"username": "alice", "role": "ADMIN"},
            MappingProxyType({"username": "inconnu"}),
            MappingProxyType({"username": ["alice"]}),
            MappingProxyType({}),
            "alice",
        ]
        for session in fausses:
            resultat = cyberlab.consulter_dossier("D-001", session)
            self.assertEqual(resultat, {"statut": "refus"})
        gonflee = MappingProxyType({"username": "bob", "role": "ADMIN"})
        self.assertEqual(cyberlab.role_de(gonflee), "LECTEUR")
        self.assertFalse(cyberlab.autoriser_action(gonflee, "supprimer"))

    def test_sessions_isolees(self):
        self.assertEqual(cyberlab.role_de(self.alice), "ADMIN")
        self.assertEqual(cyberlab.role_de(self.bob), "LECTEUR")
        self.assertIsNot(self.alice, self.bob)
        with self.assertRaises(TypeError):
            self.bob["username"] = "alice"

    def test_consultation_et_messages_generiques(self):
        ok = cyberlab.consulter_dossier("D-001", self.bob)
        self.assertEqual(ok["statut"], "ok")
        ok["dossier"]["titre"] = "modifié"
        self.assertEqual(cyberlab.DOSSIERS["D-001"]["titre"],
                         "Exercice de test")
        self.assertEqual(
            cyberlab.consulter_dossier("D-999", self.bob),
            {"statut": "erreur", "message": "Dossier introuvable."})
        self.assertEqual(
            cyberlab.consulter_dossier("../secret", self.bob),
            {"statut": "erreur", "message": "Identifiant invalide."})

    def test_panne_du_service_refusee_sans_fuite(self):
        with self.assertLogs("cyberlab.securite", "WARNING") as capture:
            self.assertFalse(
                cyberlab.autoriser_si_service_actif("panne-demo"))
        self.assertNotIn("panne-demo", "".join(capture.output))
        self.assertTrue(cyberlab.autoriser_si_service_actif("alice"))
        self.assertFalse(cyberlab.autoriser_si_service_actif("inconnu"))
        self.assertFalse(cyberlab.autoriser_si_service_actif(["alice"]))

    def test_journaux_independants(self):
        premier = cyberlab.journaliser("session 1")
        second = cyberlab.journaliser("session 2")
        self.assertEqual((premier, second), (["session 1"], ["session 2"]))
        cyberlab.journaliser("ajout", premier)
        self.assertEqual(premier, ["session 1"])

    def test_journal_sans_secret(self):
        entree = cyberlab.journaliser("jeton=DEMO-ALICE-001")[0]
        self.assertEqual(entree, "jeton=[MASQUE]")
        with self.assertRaises(ValueError):
            cyberlab.journaliser("x" * 501)
        with self.assertRaises(TypeError):
            cyberlab.journaliser(123)

    def test_fragmentation(self):
        self.assertEqual(cyberlab.fragmenter("ABCDEFGH", 3),
                         ["ABC", "DEF", "GH"])
        for texte, taille in [("test", 0), ("test", -5), ("test", 64_001),
                              ("x" * 1_000_001, 1000), ("x" * 5_001, 1)]:
            with self.assertRaises(ValueError):
                cyberlab.fragmenter(texte, taille)
        for texte, taille in [("test", "3"), ("test", True), (b"test", 2)]:
            with self.assertRaises(TypeError):
                cyberlab.fragmenter(texte, taille)

    def test_quota_nominal(self):
        quota = cyberlab.Quota(Decimal("10.00"))
        quota.deposer(Decimal("5.50"))
        quota.retirer(Decimal("5.00"))
        self.assertEqual(quota.solde, Decimal("10.50"))

    def test_quota_refus(self):
        quota = cyberlab.Quota(Decimal("10.00"))
        for valeur in ["500.00", "-5.00", "0", "NaN", "Infinity", "0.001"]:
            with self.assertRaises(ValueError):
                quota.retirer(Decimal(valeur))
        with self.assertRaises(ValueError):
            quota.deposer(cyberlab.SOLDE_MAX)
        with self.assertRaises(TypeError):
            quota.retirer(1.5)
        with self.assertRaises(AttributeError):
            quota.solde = Decimal("9999.00")
        self.assertEqual(quota.solde, Decimal("10.00"))

    def test_integrite(self):
        chemin = self._fichier("abc")
        reference = ("ba7816bf8f01cfea414140de5dae2223"
                     "b00361a396177a9cb410ff61f20015ad")
        self.assertTrue(cyberlab.verifier_integrite(chemin, reference))
        self.assertFalse(cyberlab.verifier_integrite(chemin, "0" * 64))
        with self.assertRaises(ValueError):
            cyberlab.verifier_integrite(chemin, "abc")

    def test_erreur_fichier_sans_chemin(self):
        with self.assertRaises(FileNotFoundError) as capture:
            cyberlab.sha256_fichier(Path("dossier-interne/absent.txt"))
        self.assertNotIn("dossier-interne", str(capture.exception))

    def test_analyse_du_journal_fictif(self):
        compteurs, sans_ip = cyberlab.analyser_journal(
            RACINE / "fixtures" / "access.log")
        self.assertEqual(dict(compteurs),
                         {"192.0.2.10": 1, "203.0.113.8": 1})
        self.assertEqual(sans_ip, 1)

    def test_motif_or_et_faux_positif(self):
        chemin = self._fichier(
            "192.0.2.1 GET /?q=%27%20OR%20%271%27%3D%271 200\n"
            "192.0.2.2 GET /?q=FOR%201=1 200\n")
        compteurs, _ = cyberlab.analyser_journal(chemin)
        self.assertEqual(dict(compteurs), {"192.0.2.1": 1})

    def test_ligne_de_journal_trop_longue(self):
        with self.assertRaises(ValueError):
            cyberlab.analyser_journal(self._fichier("x" * 5_000))

    def test_reponses_simulees(self):
        self.assertEqual(cyberlab.classer_reponse_simulee("TIMEOUT"),
                         "Résultat indéterminé.")
        self.assertEqual(cyberlab.classer_reponse_simulee(["SYN_ACK"]),
                         "Réponse inconnue.")


if __name__ == "__main__":
    unittest.main()
