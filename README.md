# CyberLab — Atelier 1 (Étudiant A)

Application pédagogique locale ; comptes, jetons et données fictifs.
Python 3.10 ou plus récent, bibliothèque standard uniquement.

## Vérification (depuis ce dossier)

    python -m unittest discover -s tests -v
    python -m pip install -r requirements-dev.txt
    python -m bandit -r src/
    python demo_refus.py
