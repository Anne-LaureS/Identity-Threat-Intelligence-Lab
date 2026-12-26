"""Étape 4 : quels privilèges a le compte visé ?

Pour le MVP, les rôles viennent d'un fichier JSON. Okta le remplacera plus tard.
"""
import json


def load_directory(path):
    with open(path, encoding="utf-8") as f:
        # Windows ne distingue pas les majuscules dans les noms de compte.
        return {name.lower(): context for name, context in json.load(f).items()}


def iam_context(username, directory):
    """None si l'alerte n'a pas de compte ou si le compte est inconnu : on ne suppose rien."""
    return directory.get(username.lower()) if username else None
