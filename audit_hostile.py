"""Audit (Étudiant B) : entrées hostiles locales, non destructives (données fictives)."""
import sys
import tempfile
from decimal import Decimal
from pathlib import Path
from types import MappingProxyType as P

# Chemin de confiance : le dossier src/ du projet (CM1 p. 37).
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))
import cyberlab as c  # noqa: E402

print("B5  rôle/utilisateur inconnu :", c.autoriser_action(P({"username": "inconnu"}), "lire"))
print("B5  action inconnue          :", c.autoriser_action(P({"username": "alice"}), "inconnue"))
print("B6  session forgée (alice)   :", c.autoriser_action(P({"username": "alice"}), "supprimer"), "<- Constat n°1")
print("B6  dict simple              :", c.autoriser_action({"username": "alice"}, "supprimer"))
print("B7  jeton de 500 caractères  :", c.authentifier("alice", "A" * 500))
print("B8  jeton non ASCII          :", c.authentifier("alice", "é-jeton"))

essais = [
    ("B9  montant négatif         ", lambda: c.Quota().retirer(Decimal("-5.00"))),
    ("B10 montant NaN             ", lambda: c.Quota().retirer(Decimal("NaN"))),
    ("B10 montant Infinity        ", lambda: c.Quota().retirer(Decimal("Infinity"))),
    ("B11 fragment de taille 0    ", lambda: c.fragmenter("abc", 0)),
    ("B11 fragment de taille -2   ", lambda: c.fragmenter("abc", -2)),
    ("B12 texte de 1 000 001 car. ", lambda: c.fragmenter("A" * 1_000_001, 1000)),
]
for nom, essai in essais:
    try:
        essai()
        print(nom, ": ACCEPTÉ (anomalie)")
    except Exception as erreur:
        print(nom, ":", type(erreur).__name__, "-", erreur)

with tempfile.TemporaryDirectory() as dossier:
    chemin = Path(dossier) / "long.log"
    chemin.write_text("x" * 5_000, encoding="utf-8")
    try:
        c.analyser_journal(chemin)
        print("B13 ligne trop longue        : ACCEPTÉE (anomalie)")
    except ValueError as erreur:
        print("B13 ligne trop longue        : ValueError -", erreur)
