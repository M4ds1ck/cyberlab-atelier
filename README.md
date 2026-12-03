# CyberLab — Atelier 1 (Étudiant A : développeur, Étudiant B : audit)

Application pédagogique locale ; comptes, jetons et données fictifs.
Python 3.10 ou plus récent, bibliothèque standard uniquement.

## Vérification (depuis ce dossier)

    python -m unittest discover -s tests -v      # 19 tests de sécurité
    python -m pip install -r requirements-dev.txt
    python -m bandit -r src/                     # analyse statique
    safety scan                                  # dépendances (Safety configuré)
    python demo_refus.py                         # démonstration des refus
    python audit_hostile.py                      # essais hostiles de l'audit (B5 à B13)

Créer l'environnement virtuel À LA RACINE du projet (python -m venv .venv),
pas dans src/, pour que Bandit ne parcoure que le code de l'application.
