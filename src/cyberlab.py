"""CyberLab - version sécurisée (Atelier 1, Étudiant A).

Application pédagogique locale : comptes, jetons et dossiers sont fictifs.
Seule la bibliothèque standard de Python est utilisée.
"""

from collections import Counter
from decimal import Decimal, InvalidOperation
from pathlib import Path
from types import MappingProxyType
from urllib.parse import unquote_plus
import hashlib
import ipaddress
import logging
import re
import secrets
import threading

logger = logging.getLogger("cyberlab.securite")


# --- Configuration immuable ---

def _figer(table: dict) -> MappingProxyType:
    """Vue en lecture seule sur des copies : aucune référence modifiable."""
    return MappingProxyType(
        {cle: MappingProxyType(dict(val)) for cle, val in table.items()}
    )


# Comptes et jetons fictifs réservés à l'exercice.
UTILISATEURS = _figer({
    "alice": {"jeton": "DEMO-ALICE-001", "role": "ADMIN"},
    "bob": {"jeton": "DEMO-BOB-002", "role": "LECTEUR"},
})

PERMISSIONS = MappingProxyType({
    "ADMIN": frozenset({"lire", "supprimer"}),
    "ANALYSTE": frozenset({"lire", "analyser"}),
    "LECTEUR": frozenset({"lire"}),
})

DOSSIERS = _figer({
    "D-001": {"titre": "Exercice de test", "contenu": "Donnée fictive A"},
    "D-002": {"titre": "Autre exercice", "contenu": "Donnée fictive B"},
})


# --- Authentification et sessions (aucune session globale) ---

MAX_JETON = 128


def verifier_jeton(nom: str, jeton_saisi: str) -> bool:
    """Compare un jeton de démonstration avec secrets.compare_digest."""
    if not isinstance(nom, str) or not isinstance(jeton_saisi, str):
        return False
    if len(jeton_saisi) > MAX_JETON:
        return False
    utilisateur = UTILISATEURS.get(nom)
    if utilisateur is None:
        return False
    try:
        # En octets : compare_digest refuse les chaînes non ASCII (TypeError).
        saisi = jeton_saisi.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return secrets.compare_digest(saisi, utilisateur["jeton"].encode("utf-8"))


def _creer_session(nom: str) -> MappingProxyType:
    """Interne : réservé à authentifier. Session en lecture seule, sans rôle."""
    return MappingProxyType({"username": nom})


def authentifier(nom: str, jeton: str) -> MappingProxyType | None:
    """Renvoie une session propre à l'appelant, ou None en cas d'échec."""
    if not verifier_jeton(nom, jeton):
        return None
    return _creer_session(nom)


def role_de(session: MappingProxyType | None) -> str | None:
    """Rôle relu dans la source de confiance (UTILISATEURS), jamais dans la session."""
    if not isinstance(session, MappingProxyType):
        return None
    nom = session.get("username")
    if not isinstance(nom, str) or nom not in UTILISATEURS:
        return None
    return UTILISATEURS[nom]["role"]


# --- Contrôle d'accès : refus par défaut ---

def autoriser_action(session: MappingProxyType | None, action: str) -> bool:
    """N'autorise que les actions explicitement accordées au rôle."""
    role = role_de(session)
    if role is None or not isinstance(action, str):
        return False
    return action in PERMISSIONS.get(role, frozenset())


FORMAT_DOSSIER = re.compile(r"D-[0-9]{3}")


def consulter_dossier(identifiant: str, session: MappingProxyType | None) -> dict:
    """Consulte un dossier ; les messages ne révèlent aucun détail interne."""
    if not autoriser_action(session, "lire"):
        return {"statut": "refus"}
    if (not isinstance(identifiant, str)
            or not FORMAT_DOSSIER.fullmatch(identifiant)):
        return {"statut": "erreur", "message": "Identifiant invalide."}
    if identifiant not in DOSSIERS:
        return {"statut": "erreur", "message": "Dossier introuvable."}
    return {"statut": "ok", "dossier": dict(DOSSIERS[identifiant])}


# --- Service de statut simulé : échec fermé ---

def service_statut_simule(nom: str) -> str:
    """Service fictif : aucun accès à une base réelle."""
    if nom == "panne-demo":
        raise TimeoutError("Panne simulée du service CyberLab")
    if nom in UTILISATEURS:
        return "ACTIF"
    return "INCONNU"


def autoriser_si_service_actif(nom: str) -> bool:
    """Toute panne du service conduit à un refus."""
    if not isinstance(nom, str):
        return False
    try:
        return service_statut_simule(nom) == "ACTIF"
    except Exception as erreur:
        # Ni la saisie ni le détail de l'exception ne sont journalisés.
        logger.warning("Service d'autorisation indisponible (%s)",
                       type(erreur).__name__)
        return False


# --- Journal d'événements ---

MAX_MESSAGE = 500
MAX_ENTREES = 1_000
MOTIF_JETON = re.compile(r"DEMO-[A-Z]+-[0-9]+", re.IGNORECASE)


def journaliser(message: str, logs: list[str] | None = None) -> list[str]:
    """Renvoie une nouvelle liste ; les jetons de démonstration sont masqués."""
    if not isinstance(message, str):
        raise TypeError("Le message doit être une chaîne.")
    if len(message) > MAX_MESSAGE:
        raise ValueError("Message trop long.")
    if logs is not None and not isinstance(logs, list):
        raise TypeError("Le journal doit être une liste.")
    if logs is not None and len(logs) >= MAX_ENTREES:
        raise ValueError("Journal plein.")
    propre = MOTIF_JETON.sub("[MASQUE]", message)
    nouveaux = [] if logs is None else logs.copy()
    nouveaux.append(propre)
    return nouveaux


# --- Découpage borné ---

MAX_TEXTE = 1_000_000
MAX_TAILLE = 64_000
MAX_FRAGMENTS = 5_000


def fragmenter(texte: str, taille: int) -> list[str]:
    """Découpe un texte après validation des types et des limites."""
    if not isinstance(texte, str):
        raise TypeError("Le texte doit être une chaîne.")
    if type(taille) is not int:
        raise TypeError("La taille doit être un entier.")
    if not 1 <= taille <= MAX_TAILLE:
        raise ValueError("Taille de fragment hors limites.")
    if len(texte) > MAX_TEXTE:
        raise ValueError("Texte trop long.")
    if (len(texte) + taille - 1) // taille > MAX_FRAGMENTS:
        raise ValueError("Trop de fragments.")
    return [texte[i:i + taille] for i in range(0, len(texte), taille)]


# --- Quota fictif ---

SOLDE_MAX = Decimal("1000000.00")
CENTIME = Decimal("0.01")


def valider_montant(montant: Decimal) -> Decimal:
    """Accepte un Decimal fini, entre 0 et le plafond, à 2 décimales au plus."""
    if not isinstance(montant, Decimal):
        raise TypeError("Le montant doit être un Decimal.")
    if not montant.is_finite():
        raise ValueError("Le montant doit être fini.")
    if not 0 <= montant <= SOLDE_MAX:
        raise ValueError("Montant hors limites.")
    try:
        arrondi = montant.quantize(CENTIME)
    except InvalidOperation:
        raise ValueError("Le montant n'est pas valide.") from None
    if arrondi != montant:
        raise ValueError("Deux décimales au maximum.")
    return arrondi


class Quota:
    """Solde en lecture seule ; chaque opération est vérifiée sous verrou."""

    def __init__(self, solde_initial: Decimal = Decimal("10.00")):
        self.__solde = valider_montant(solde_initial)
        self.__verrou = threading.Lock()

    @property
    def solde(self) -> Decimal:
        return self.__solde

    def deposer(self, montant: Decimal) -> None:
        montant = valider_montant(montant)
        if montant <= 0:
            raise ValueError("Le dépôt doit être positif.")
        with self.__verrou:
            if self.__solde + montant > SOLDE_MAX:
                raise ValueError("Plafond dépassé.")
            self.__solde += montant

    def retirer(self, montant: Decimal) -> None:
        montant = valider_montant(montant)
        if montant <= 0:
            raise ValueError("Le retrait doit être positif.")
        # Test et débit indissociables, même avec plusieurs threads.
        with self.__verrou:
            if montant > self.__solde:
                raise ValueError("Solde insuffisant.")
            self.__solde -= montant


# --- Intégrité des fichiers de test ---

TAILLE_BLOC = 1024 * 1024
MAX_FICHIER = 10 * TAILLE_BLOC
FORMAT_SHA256 = re.compile(r"[0-9a-fA-F]{64}")


def _verifier_chemin(chemin: Path) -> None:
    if not isinstance(chemin, Path):
        raise TypeError("Le chemin doit être un objet Path.")
    if not chemin.is_file():
        # Le chemin n'est pas répété dans le message.
        raise FileNotFoundError("Fichier de test introuvable.")
    if chemin.stat().st_size > MAX_FICHIER:
        raise ValueError("Fichier trop volumineux.")


def sha256_fichier(chemin: Path) -> str:
    """Empreinte SHA-256 calculée par blocs."""
    _verifier_chemin(chemin)
    empreinte = hashlib.sha256()
    with chemin.open("rb") as fichier:
        for bloc in iter(lambda: fichier.read(TAILLE_BLOC), b""):
            empreinte.update(bloc)
    return empreinte.hexdigest()


def verifier_integrite(chemin: Path, empreinte_attendue: str) -> bool:
    """Compare à une référence qui doit provenir d'une source de confiance."""
    if (not isinstance(empreinte_attendue, str)
            or not FORMAT_SHA256.fullmatch(empreinte_attendue)):
        raise ValueError("Empreinte de référence invalide.")
    return secrets.compare_digest(
        sha256_fichier(chemin), empreinte_attendue.lower()
    )


# --- Analyse de journaux : les motifs sont des indices, pas des preuves ---

MAX_LIGNE = 4_096
MAX_LIGNES = 100_000
MOTIFS_SUSPECTS = (
    re.compile(r"\bUNION\s+(?:ALL\s+)?SELECT\b", re.IGNORECASE),
    re.compile(r"""\bOR\s+['"]?1['"]?\s*=\s*['"]?1\b""", re.IGNORECASE),
    re.compile(r"\bDROP\s+TABLE\b", re.IGNORECASE),
)


def extraire_ip(ligne: str) -> str | None:
    """Extrait et valide l'adresse IP de la première colonne."""
    colonnes = ligne.split(maxsplit=1)
    if not colonnes:
        return None
    try:
        return str(ipaddress.ip_address(colonnes[0]))
    except ValueError:
        return None


def analyser_journal(chemin: Path) -> tuple[Counter, int]:
    """Compte les lignes suspectes par IP, avec un nombre de lectures borné."""
    _verifier_chemin(chemin)
    compteurs: Counter = Counter()
    lignes_sans_ip = 0
    with chemin.open("r", encoding="utf-8", errors="replace") as fichier:
        for numero, ligne in enumerate(fichier, start=1):
            if numero > MAX_LIGNES or len(ligne) > MAX_LIGNE:
                raise ValueError("Journal hors limites.")
            decodee = unquote_plus(ligne)
            if not any(motif.search(decodee) for motif in MOTIFS_SUSPECTS):
                continue
            ip = extraire_ip(ligne)
            if ip is None:
                lignes_sans_ip += 1
            else:
                compteurs[ip] += 1
    return compteurs, lignes_sans_ip


# --- Réponses réseau simulées ---

def classer_reponse_simulee(reponse: str) -> str:
    """Classe une réponse fictive sans émettre de paquet."""
    if not isinstance(reponse, str):
        return "Réponse inconnue."
    if reponse == "SYN_ACK":
        return "Le service semble répondre."
    if reponse == "RST_ACK":
        return "Le port semble fermé."
    if reponse in {"TIMEOUT", "ICMP_UNREACHABLE"}:
        return "Résultat indéterminé."
    return "Réponse inconnue."
