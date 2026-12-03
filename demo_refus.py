"""Démonstration des refus de CyberLab (comptes et jetons fictifs)."""
import sys
from decimal import Decimal
from pathlib import Path
from types import MappingProxyType

# Chemin de confiance : le dossier src/ du projet (aucun module de src/ ne porte
# le nom d'un module standard). Aucun chemin externe n'est ajouté (CM1 p. 37).
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))
import cyberlab as c  # noqa: E402

s = c.authentifier("bob", "DEMO-BOB-002")
print("bob lire      :", c.autoriser_action(s, "lire"))
print("bob supprimer :", c.autoriser_action(s, "supprimer"))
print("session forgee:", c.autoriser_action(MappingProxyType({"username": "root"}), "supprimer"))
print("dict simple   :", c.autoriser_action({"username": "alice"}, "supprimer"))
print("jeton non ASCII:", c.authentifier("alice", "é-jeton"))
print("journal       :", c.journaliser("connexion DEMO-ALICE-001"))
try:
    c.fragmenter("abc", 0)
except ValueError as e:
    print("fragmenter(0) :", e)
try:
    c.Quota(Decimal("10.00")).retirer(Decimal("NaN"))
except ValueError as e:
    print("retrait NaN   :", e)
