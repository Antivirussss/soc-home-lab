#!/usr/bin/env python3
"""Triage d'un journal d'authentification SSH (auth.log).

Objectif SOC : repérer rapidement les adresses IP sources qui accumulent
les échecs d'authentification SSH, signe possible d'une attaque par
force brute, et lister les comptes visés.

Le fichier d'exemple fourni dans examples/ contient des logs SIMULÉS,
générés pour l'apprentissage. Le script fonctionne de la même façon sur
un vrai auth.log de lab.

Usage :
    python3 triage_auth_log.py <fichier_auth.log> [--seuil N]

Par défaut, une IP est signalée comme suspecte à partir de 10 échecs.
"""

import argparse
import re
import sys
from collections import Counter, defaultdict

# Ligne type d'un échec SSH dans auth.log :
# Dec 15 02:11:03 serveur sshd[1201]: Failed password for root from 203.0.113.45 port 51122 ssh2
# La variante "invalid user" signale un compte qui n'existe pas sur la machine.
MOTIF_ECHEC = re.compile(
    r"^(?P<date>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+.*sshd\[\d+\]:\s+"
    r"Failed password for (?:invalid user )?(?P<compte>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port \d+"
)

# Connexion réussie : utile au triage pour vérifier si une IP suspecte
# a fini par entrer, ou si un utilisateur légitime s'est trompé puis connecté.
MOTIF_SUCCES = re.compile(
    r"^(?P<date>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+.*sshd\[\d+\]:\s+"
    r"Accepted (?:password|publickey) for (?P<compte>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port \d+"
)


def analyser(chemin):
    """Lit le journal et agrège échecs et succès par IP source."""
    echecs_par_ip = Counter()
    comptes_vises = defaultdict(Counter)
    premier_echec = {}
    dernier_echec = {}
    succes_par_ip = Counter()

    with open(chemin, encoding="utf-8", errors="replace") as fichier:
        for ligne in fichier:
            match = MOTIF_ECHEC.search(ligne)
            if match:
                ip = match.group("ip")
                echecs_par_ip[ip] += 1
                comptes_vises[ip][match.group("compte")] += 1
                premier_echec.setdefault(ip, match.group("date"))
                dernier_echec[ip] = match.group("date")
                continue
            match = MOTIF_SUCCES.search(ligne)
            if match:
                succes_par_ip[match.group("ip")] += 1

    return echecs_par_ip, comptes_vises, premier_echec, dernier_echec, succes_par_ip


def main():
    parser = argparse.ArgumentParser(
        description="Signale les IP sources avec de nombreux échecs SSH."
    )
    parser.add_argument("fichier", help="Chemin du fichier auth.log à analyser")
    parser.add_argument(
        "--seuil",
        type=int,
        default=10,
        help="Nombre d'échecs à partir duquel une IP est suspecte (défaut : 10)",
    )
    args = parser.parse_args()

    try:
        echecs, comptes, premier, dernier, succes = analyser(args.fichier)
    except FileNotFoundError:
        print(f"Fichier introuvable : {args.fichier}", file=sys.stderr)
        return 1

    total_echecs = sum(echecs.values())
    print(f"Analyse de {args.fichier}")
    print(f"Échecs d'authentification SSH : {total_echecs} "
          f"depuis {len(echecs)} IP source(s), seuil de suspicion : {args.seuil}\n")

    if not echecs:
        print("Aucun échec SSH trouvé dans ce journal.")
        return 0

    print(f"{'IP source':<18} {'Échecs':>6}  {'Succès':>6}  Verdict")
    print("-" * 64)
    for ip, nombre in echecs.most_common():
        verdict = "SUSPECTE (force brute possible)" if nombre >= args.seuil else "à surveiller"
        print(f"{ip:<18} {nombre:>6}  {succes.get(ip, 0):>6}  {verdict}")

    suspectes = [ip for ip, n in echecs.items() if n >= args.seuil]
    for ip in suspectes:
        print(f"\nDétail IP suspecte {ip} :")
        print(f"  Fenêtre d'activité : {premier[ip]} → {dernier[ip]}")
        print("  Comptes visés : " + ", ".join(
            f"{compte} ({n})" for compte, n in comptes[ip].most_common()
        ))
        if succes.get(ip):
            print("  ⚠️ Cette IP a aussi réussi une connexion : escalade immédiate.")
        else:
            print("  Aucune connexion réussie depuis cette IP dans le journal.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
