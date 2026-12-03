# CyberLab Atelier

**CyberLab Atelier** est un atelier pratique de cybersécurité conçu pour apprendre à analyser, explorer et renforcer des environnements numériques dans un cadre contrôlé.

Ce dépôt contient des exercices, des exemples et des ressources destinés à l'apprentissage de concepts essentiels de la sécurité informatique.

> [!WARNING]
> Les techniques présentées doivent être utilisées uniquement dans un environnement autorisé, personnel ou dédié à la formation. Ne les appliquez jamais sur des systèmes, réseaux ou données sans autorisation explicite.

## Objectifs

Cet atelier permet notamment :

- de découvrir les bases de la cybersécurité ;
- d'analyser des configurations et des fichiers potentiellement vulnérables ;
- de comprendre les risques liés aux mauvaises pratiques de sécurité ;
- d'apprendre à identifier et corriger certaines failles ;
- de pratiquer dans un environnement sécurisé ;
- de développer des méthodes d'investigation structurées.

## Contenu du workshop

Selon les modules disponibles dans le dépôt, le workshop peut couvrir :

- les fondamentaux du réseau ;
- l'analyse de vulnérabilités ;
- les bases de la sécurité offensive ;
- la sécurité défensive ;
- l'analyse de journaux ;
- les scripts d'automatisation ;
- la recherche de mauvaise configuration ;
- les bonnes pratiques de durabilité et de protection.

## Technologies

Le dépôt est principalement écrit en **Python**.

Il peut notamment servir à manipuler :

- des scripts d'analyse ;
- des outils en ligne de commande ;
- des fichiers de données ;
- des exemples de scans ou d'audits ;
- des environnements de simulation.

## Prérequis

Avant de commencer, il est recommandé de disposer de :

- Python 3 ;
- Git ;
- un terminal ;
- un environnement virtuel Python ;
- des connaissances de base en informatique ;
- une compréhension minimale du réseau ;
- un environnement de test isolé.

## Installation

Clonez le dépôt :

```bash
git clone https://github.com/M4ds1ck/cyberlab-atelier.git
cd cyberlab-atelier
```

Créez un environnement virtuel :

```bash
python -m venv .venv
```

Activez-le :

### Linux/macOS

```bash
source .venv/bin/activate
```

### Windows

```bash
.venv\Scripts\activate
```

Installez les dépendances lorsqu'elles sont présentes :

```bash
pip install -r requirements.txt
```

## Utilisation

Consultez les fichiers et dossiers du dépôt afin d'identifier les exercices disponibles.

Certaines opérations peuvent être lancées depuis le terminal avec :

```bash
python script.py
```

Remplacez `script.py` par le nom du script que vous souhaitez exécuter.

Pour obtenir des informations supplémentaires sur un outil Python :

```bash
python script.py --help
```

## Organisation recommandée

```text
cyberlab-atelier/
├── exercices/          # Énoncés et exercices pratiques
├── outils/             # Scripts et utilitaires
├── ressources/         # Données, configurations ou supports
├── solutions/          # Corrections et explications
├── tests/              # Fichiers de vérification
└── README.md           # Présentation du projet
```

## Exercice type

Un atelier peut suivre cette démarche :

1. Lire attentivement l'objectif du module.
2. Identifier les informations utiles.
3. Observer les fichiers ou le système étudié.
4. Formuler une hypothèse.
5. Exécuter les tests dans l'environnement prévu.
6. Relever les preuves trouvées.
7. Proposer une correction ou une mesure de protection.
8. Vérifier que la solution fonctionne.

Cette approche favorise la compréhension des vulnérabilités plutôt que leur simple exploitation.

## Sécurité et éthique

CyberLab Atelier a pour objectif l'apprentissage responsable.

Les participants doivent :

- demander l'autorisation avant toute opération ;
- travailler dans un environnement contrôlé ;
- ne pas diffuser de données sensibles ;
- éviter toute action susceptible d'impacter des tiers ;
- documenter clairement leurs résultats ;
- appliquer les bonnes pratiques de gestion des secrets ;
- utiliser les connaissances acquises de manière légitime.

## Contribution

Les contributions sont les bienvenues.

Pour proposer une amélioration :

1. Forkez le dépôt.
2. Créez une branche dédiée :

```bash
git checkout -b feature/nouvelle-fonctionnalite
```

3. Effectuez vos modifications.
4. Vérifiez le fonctionnement des scripts.
5. Créez une Pull Request avec une description claire.

Les propositions peuvent concerner :

- de nouveaux exercices ;
- des corrections ;
- des améliorations de documentation ;
- des tests ;
- des scripts supplémentaires ;
- des corrections de bugs.

## Licence

Ajoutez ici la licence choisie pour le projet, par exemple MIT, GPL ou Apache 2.0.

## Auteur

Projet créé par **M4ds1ck** & **MAAZOUZ**.

.

> CyberLab Atelier est destiné à être utilisé dans un cadre éducatif, légal et éthique.
