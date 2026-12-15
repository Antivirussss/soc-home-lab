# Brute force SSH : de l'alerte au triage

Premier write-up du home lab SOC. Objectif : dérouler le triage complet
d'une alerte d'échecs d'authentification SSH répétés, comme le ferait un
analyste SOC de niveau 1.

> ⚠️ **Logs simulés.** Le journal analysé ici
> ([`examples/auth.log.simule`](../examples/auth.log.simule)) a été généré
> par mes soins pour l'apprentissage. Les adresses IP utilisées
> (203.0.113.0/24, 198.51.100.0/24) sont des plages réservées à la
> documentation. Aucun incident réel n'est décrit.

## 1. Contexte

Un serveur Linux de lab (`lab-serveur`) expose SSH sur le port 22.
La règle de détection
[`ssh-echecs-authentification-repetes.yml`](../detections/ssh-echecs-authentification-repetes.yml)
se déclenche quand une même IP source dépasse 10 échecs d'authentification
en 5 minutes.

À 02 h 11, l'alerte part. Question du triage : **vrai positif ou faux
positif ?** Et si c'est une attaque, l'attaquant est-il entré ?

## 2. Ce que disent les logs

Extrait du journal simulé (premières lignes de la rafale) :

```text
Dec 15 02:11:03 lab-serveur sshd[1201]: Failed password for root from 203.0.113.45 port 51122 ssh2
Dec 15 02:11:05 lab-serveur sshd[1201]: Failed password for root from 203.0.113.45 port 51124 ssh2
Dec 15 02:11:07 lab-serveur sshd[1201]: Failed password for admin from 203.0.113.45 port 51126 ssh2
Dec 15 02:11:09 lab-serveur sshd[1201]: Failed password for ubuntu from 203.0.113.45 port 51128 ssh2
Dec 15 02:11:11 lab-serveur sshd[1201]: Failed password for invalid user oracle from 203.0.113.45 port 51130 ssh2
```

Le script de triage
([`scripts/triage_auth_log.py`](../scripts/triage_auth_log.py)) agrège le
journal complet :

```text
Analyse de examples/auth.log.simule
Échecs d'authentification SSH : 19 depuis 3 IP source(s), seuil de suspicion : 10

IP source          Échecs  Succès  Verdict
----------------------------------------------------------------
203.0.113.45           14       0  SUSPECTE (force brute possible)
198.51.100.7            3       0  à surveiller
192.168.1.20            2       2  à surveiller

Détail IP suspecte 203.0.113.45 :
  Fenêtre d'activité : Dec 15 02:11:03 → Dec 15 02:11:29
  Comptes visés : root (6), admin (3), ubuntu (2), oracle (1), test (1), postgres (1)
  Aucune connexion réussie depuis cette IP dans le journal.
```

## 3. Chronologie

| Heure | Événement |
|---|---|
| 02 h 11 min 03 s | Premier échec SSH depuis 203.0.113.45, compte `root` |
| 02 h 11 min 03 s → 29 s | 14 échecs en 26 secondes, soit environ 1 tentative toutes les 2 secondes : rythme d'outil automatisé, pas d'un humain |
| 02 h 14 | 2 échecs depuis 192.168.1.20 (réseau local, compte `mehdi`), puis connexion réussie : utilisateur légitime qui s'est trompé |
| 03 h 02 | 3 échecs depuis 198.51.100.7 sur `pi` et `root` : bruit de fond Internet, sous le seuil |
| 08 h 30 | Connexion par clé réussie depuis le réseau local |

## 4. Analyse

Plusieurs indices convergent pour l'IP 203.0.113.45 :

- **Volume et cadence** : 14 tentatives en 26 secondes, régulière.
  Un humain qui se trompe ne produit pas ce motif.
- **Comptes visés** : `root`, `admin`, `ubuntu`, `oracle`, `test`,
  `postgres`… C'est la liste des comptes par défaut des distributions et
  des services courants. L'attaquant ne connaît pas les comptes réels de
  la machine, il essaie un dictionnaire générique.
- **Comptes inexistants** : `invalid user oracle`, `test`, `postgres`
  montrent que ces comptes n'existent pas sur le serveur. Un utilisateur
  légitime ne se connecte pas avec des comptes qu'il n'a pas.
- **Horaire** : 02 h 11, hors des habitudes d'administration du lab.
- **Aucun succès** : aucune ligne `Accepted` depuis cette IP. L'attaque
  a échoué sur cette fenêtre.

À l'inverse, 192.168.1.20 illustre le **faux positif typique** : 2 échecs
sur un compte réel, depuis le réseau local, suivis d'une connexion
réussie. C'est moi qui me suis trompé de mot de passe. Même type d'alerte,
verdict opposé : c'est tout l'intérêt du triage.

## 5. Verdict

**Vrai positif, attaque par force brute SSH (MITRE ATT&CK T1110.001),
sans compromission constatée** sur la fenêtre analysée : aucune connexion
réussie depuis l'IP attaquante.

Sévérité : moyenne. L'attaque est réelle mais générique et infructueuse ;
elle deviendrait critique si un `Accepted` apparaissait depuis la même IP,
ou si les tentatives ciblaient un compte réel avec un rythme lent
(pulvérisation de mots de passe, plus difficile à détecter par seuil).

## 6. Réponse

Actions de premier niveau, dans l'ordre :

1. **Bloquer l'IP source** au pare-feu et vérifier qu'elle ne revient pas
   sous une autre forme.
2. **Vérifier l'absence de compromission** : chercher dans le journal tout
   `Accepted` depuis cette IP, contrôler les comptes créés récemment et
   les clés SSH autorisées (`~/.ssh/authorized_keys`).
3. **Durcir SSH** : authentification par clé uniquement
   (`PasswordAuthentication no`), interdire la connexion directe de
   `root` (`PermitRootLogin no`), limiter les comptes autorisés
   (`AllowUsers`).
4. **Mettre en place un bannissement automatique** (fail2ban ou équivalent)
   pour que la prochaine rafale soit coupée sans intervention humaine.
5. **Documenter** : ce write-up, avec la chronologie et le verdict, pour
   que le prochain analyste retrouve le contexte.

## 7. Le pont avec l'offensif

Côté attaquant, cette séquence commence presque toujours par de la
**reconnaissance** : scanner les ports ouverts, identifier le service SSH
et sa bannière, puis lancer un dictionnaire de comptes et de mots de passe
par défaut. C'est exactement ce que fait mon outil de reconnaissance
passive sur mes autres projets : comprendre ce qu'un attaquant voit d'une
cible.

Côté SOC, cette connaissance change le triage : quand je vois `root`,
`admin`, `ubuntu`, `pi` défiler dans les logs, je sais que je regarde un
scan générique et non un attaquant qui connaît déjà mon parc. Le jour où
les tentatives viseront un compte réel et précis, le niveau d'alerte ne
sera plus le même.

## 8. Ce que j'en retiens

- Un seuil seul ne suffit pas : le verdict vient du **contexte**
  (comptes visés, cadence, horaire, succès ou non).
- La ligne `Accepted` est la plus importante du journal : c'est elle qui
  sépare « tentative » de « compromission ».
- La détection doit s'accompagner du durcissement : détecter une attaque
  que la configuration rend impossible, c'est le meilleur des deux mondes.

Prochaine étape du lab : reproduire ce scénario dans un vrai SIEM
**Wazuh** en local, avec alerte dans le dashboard et captures d'écran.
