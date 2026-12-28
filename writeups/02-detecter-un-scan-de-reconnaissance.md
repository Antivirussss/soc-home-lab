# Détecter un scan de reconnaissance : scanner son labo, vérifier que la détection le voit

Deuxième write-up du home lab SOC. Objectif : générer moi-même, en labo
autorisé, les traces d'une reconnaissance active, puis vérifier que mes
règles Sigma les voient — et documenter ce qui se passe quand elles ne les
voient pas encore.

> ⚠️ **Exercice de labo, règles non testées sur SIEM réel.** Les trois
> règles ajoutées ici
> ([`scan-ports-tcp.yml`](../detections/scan-ports-tcp.yml),
> [`sondage-chemins-sensibles.yml`](../detections/sondage-chemins-sensibles.yml),
> [`enumeration-http-options.yml`](../detections/enumeration-http-options.yml))
> sont écrites et commentées, mais **pas encore validées sur un vrai SIEM**
> (Wazuh arrive en phase 2 du lab). Les champs de log supposés
> (`src_ip`, `dst_port`, `cs-method`, `cs-uri-stem`, `sc-status`…) devront
> être adaptés au format réel des journaux, et les seuils calibrés sur le
> trafic normal, sinon faux positifs. Aucun incident réel n'est décrit.

## 1. Contexte

Mon outil
[Etape-2-reconnaissance-active](https://github.com/Antivirussss/Etape-2-reconnaissance-active)
fait, sur des cibles de labo uniquement, ce qu'un attaquant fait en phase
de reconnaissance active : scan TCP à débit limité, capture de bannières,
inspection TLS, sondes HTTP sur une liste courte de chemins sensibles.

Côté SOC, la question est simple : **si quelqu'un scannait une machine que
je surveille, est-ce que je le verrais ?** Et combien de temps après le
début du scan ?

## 2. Les trois signaux surveillés

| Règle | Signal | Niveau |
|---|---|---|
| `scan-ports-tcp.yml` | Plus de 15 ports distincts contactés en 5 minutes depuis une même source | medium |
| `sondage-chemins-sensibles.yml` | GET vers `.env`, `.git/`, `wp-config.php`, `swagger.json`… | high |
| `enumeration-http-options.yml` | Plus de 10 requêtes OPTIONS en 10 minutes depuis une même source | low |

Trois niveaux, trois lectures différentes :

- Le **scan de ports** est le signal le plus précoce : l'attaquant cartographie
  avant de choisir sa cible. C'est aussi le plus bruyant en faux positifs
  (supervision, inventaire légitime) : d'où le seuil et la fenêtre.
- Le **sondage de chemins sensibles** est le plus grave : demander `.env` ou
  `.git/HEAD` n'a presque jamais d'explication légitime depuis l'extérieur.
  Un seul GET suffit à alerter.
- Les **requêtes OPTIONS** répétées signalent une énumération des méthodes
  HTTP, mais le CORS légitime en génère aussi : niveau bas, à corréler avec
  les deux autres signaux avant de conclure.

## 3. Le protocole de l'exercice

1. **Baseline** : relever le trafic normal du labo pendant quelques jours
   pour savoir ce que « normal » veut dire avant de fixer les seuils.
2. **Scan autorisé** : lancer Etape-2 contre une machine du labo, depuis une
   IP connue, dans une fenêtre de test annoncée et documentée.
3. **Vérification** : les trois règles doivent se déclencher. Noter le délai
   entre la première sonde et l'alerte, et quelles sondes sont passées sous
   les seuils (scan lent, liste de ports courte…).
4. **Calibration** : ajuster seuils et fenêtres, puis documenter l'exception
   (source + fenêtre de test) plutôt que désactiver la règle.
5. **Rejeu** : refaire le scan après calibration pour confirmer que la
   détection voit toujours l'attaque, sans alerter sur le trafic normal.

## 4. Ce que le triage devra trancher

Quand l'alerte partira, les mêmes questions que pour le brute force SSH :

- **Qui scanne ?** Une IP du labo dans une fenêtre de test documentée, un
  outil d'inventaire connu, ou une source inconnue ?
- **À quel rythme ?** Un scan lent et étalé passe sous les seuils : c'est un
  choix d'attaquant discret, pas un hasard.
- **Qu'est-ce qui a été trouvé ?** Un port ouvert ou un fichier sensible
  exposé change la sévérité : la reconnaissance qui aboutit précède souvent
  l'exploitation.
- **Qu'est-ce qui suit ?** Un scan suivi de tentatives d'authentification
  (voir le write-up 01) n'est plus de la simple reconnaissance.

## 5. Limites honnêtes

- Règles **non testées sur SIEM réel** : syntaxe Sigma relue, champs supposés,
  seuils de départ à calibrer.
- Un scan très lent ou distribué passera sous les seuils : la détection par
  seuil a ses angles morts, à compléter par la corrélation.
- Le contenu des fichiers sensibles n'est jamais téléchargé par l'outil de
  scan : seul le code de statut HTTP est noté, côté attaque comme côté
  détection.

## 6. Ce que j'en retiens

- Détecter la reconnaissance, c'est gagner du temps : l'alerte arrive avant
  l'exploitation, pas après.
- Un seuil sans baseline produit des faux positifs, et un SOC qui croule sous
  les faux positifs finit par ignorer les vraies alertes.
- Le pont offensif/défensif est concret : je sais exactement quelles traces
  mon propre outil laisse, donc je sais quoi chercher dans les logs.

Prochaine étape : brancher ces règles sur le SIEM **Wazuh** du lab
(phase 2), rejouer le scan autorisé et publier les captures d'alerte.
