# SOC Home Lab — détection et triage d'alertes

Home lab d'apprentissage orienté **blue team / SOC**, construit par Mehdi Hichri, candidat **Analyste SOC Junior à Genève** en reconversion professionnelle.

🔗 LinkedIn : https://www.linkedin.com/in/mehdi-hichri/

## Objectif

Montrer, de bout en bout, comment je détecte et je trie une alerte de sécurité :
de la lecture des logs jusqu'au verdict et aux actions de réponse.

Mon parcours mêle sécurité terrain, support IT et pratique offensive en lab.
Ce dépôt fait le pont : **comprendre comment un attaquant reconnaît une cible
aide à savoir ce qu'un SOC doit détecter.**

## Transparence sur les données

> ⚠️ **Première phase : logs simulés.** Les journaux utilisés ici sont
> **générés par mes soins à des fins d'apprentissage**, annoncés comme tels
> dans chaque write-up. Aucune donnée réelle d'entreprise, aucun incident réel
> n'est présenté comme vécu.
>
> **Phase suivante :** mise en place d'un vrai SIEM **Wazuh** (open source)
> sur une machine adaptée, avec agents Linux et Windows, génération d'alertes
> réelles en lab local et captures d'écran. Les logs simulés seront alors
> remplacés par des détections réelles de lab.

## Architecture du lab

```text
                    ┌──────────────────────────────┐
                    │  Phase 1 (actuelle)          │
                    │  Logs simulés (auth.log…)    │
                    └──────────────┬───────────────┘
                                   │
              ┌────────────────────┼────────────────────┐
              ▼                    ▼                    ▼
     ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐
     │ Règles Sigma    │  │ Script Python   │  │ Write-ups       │
     │ detections/     │  │ de triage       │  │ de triage       │
     │                 │  │ scripts/        │  │ writeups/       │
     └─────────────────┘  └─────────────────┘  └─────────────────┘

                    ┌──────────────────────────────┐
                    │  Phase 2 (à venir)           │
                    │  Wazuh SIEM/XDR en local     │
                    │  agents Linux + Windows      │
                    │  alertes réelles de lab      │
                    └──────────────────────────────┘
```

Le lab reste **sur mon réseau local, jamais exposé sur Internet**, et
uniquement sur mes propres machines.

## Contenu du dépôt

| Dossier | Contenu |
|---|---|
| [`detections/`](detections/) | 6 règles Sigma commentées en français : échecs d'authentification SSH répétés, création de compte privilégié, exécution PowerShell encodée, scan de ports TCP, sondage de chemins sensibles, énumération HTTP OPTIONS (les 3 dernières, détection de reconnaissance active, ne sont pas encore testées sur SIEM réel) |
| [`writeups/`](writeups/) | Analyses de triage pas à pas, du premier signal au verdict |
| [`scripts/`](scripts/) | Script Python de triage d'`auth.log` : extraction des IP suspectes |
| [`examples/`](examples/) | Fichier de logs **simulés** utilisé pour tester le script |

Premier write-up : [Brute force SSH : de l'alerte au triage](writeups/01-brute-force-ssh.md)

Deuxième write-up : [Détecter un scan de reconnaissance : scanner son labo, vérifier que la détection le voit](writeups/02-detecter-un-scan-de-reconnaissance.md)

## Compétences démontrées

- Lecture et analyse de journaux d'authentification Linux (`auth.log`)
- Triage d'alerte : contexte, chronologie, verdict vrai/faux positif
- Écriture de règles de détection au format **Sigma**
- Automatisation du triage en **Python** (parsing, agrégation, seuils)
- Réponse à incident de premier niveau : confinement, durcissement, suivi
- Connaissance des techniques offensives (reconnaissance) mise au service de la détection

## Essayer le script de triage

```bash
python3 scripts/triage_auth_log.py examples/auth.log.simule
```

Le script compte les échecs d'authentification SSH par adresse IP source,
signale celles qui dépassent un seuil configurable et liste les comptes visés.

## Feuille de route

- [x] Phase 1 : logs simulés, règles Sigma, premier write-up, script de triage
- [ ] Phase 2 : SIEM Wazuh en local, agents Linux et Windows, alertes réelles de lab
- [ ] Un write-up court par semaine : la régularité compte plus que la taille
