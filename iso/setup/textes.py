#!/usr/bin/env python3
"""Génère iso/setup/kstore-setup.templates (questions debconf de l'assistant d'installation kstore, FR + EN).

Les questions existent en deux jeux : kstore-fr/* et kstore-en/* (le script choisit le jeu selon la langue choisie
à la première question), pour ne pas dépendre de la traduction de cdebconf avant que la langue de l'installateur ne
soit configurée. Usage : iso/setup/textes.py <sortie> (appelé par iso/build-iso.sh).
"""
import sys

# nom : (type, {fr: (titre, explication), en: (...)}, choix-C, choix {fr, en}, défaut)
# valeurs de keyboard-configuration/xkb-keymap de debian-installer (Choices-C de console-setup-udeb)
CLAVIERS = ['fr(latin9)', 'us', 'be', 'ch(fr)', 'ch', 'de', 'gb', 'es', 'it', 'pt', 'ca', 'nl']
NOMS_CLAVIERS = {
    'fr': ['Français (AZERTY)', 'Américain (QWERTY)', 'Belge', 'Suisse romand', 'Suisse alémanique', 'Allemand',
           'Britannique', 'Espagnol', 'Italien', 'Portugais', 'Canadien français', 'Néerlandais'],
    'en': ['French (AZERTY)', 'US English (QWERTY)', 'Belgian', 'Swiss French', 'Swiss German', 'German',
           'British English', 'Spanish', 'Italian', 'Portuguese', 'Canadian French', 'Dutch'],
}

Q = {
    'title': ('title', {'fr': ('Installation de kstore', ''), 'en': ('kstore installation', '')}, None, None, None),
    'keyboard': ('select', {
        'fr': ('Disposition du clavier :', 'Disposition utilisée pendant l\'installation et sur la console du système installé.'),
        'en': ('Keyboard layout:', 'Layout used during the installation and on the console of the installed system.')},
        CLAVIERS, NOMS_CLAVIERS, 'fr(latin9)'),
    'timezone': ('string', {
        'fr': ('Fuseau horaire :', 'Nom de fuseau IANA, par exemple Europe/Paris, Europe/Brussels, America/Montreal ou UTC.'),
        'en': ('Time zone:', 'IANA time zone name, for example Europe/Paris, Europe/London, America/New_York or UTC.')},
        None, None, 'Europe/Paris'),
    'found': ('boolean', {
        'fr': ('Utiliser le fichier de configuration trouvé ?',
               'Fichier : ${SOURCE}\n.\n${ETAT}\n.\nOui : l\'assistant ne pose que les questions auxquelles le fichier ne '
               'répond pas ; le reste du fichier (stockage, annuaire, secrets…) est appliqué au premier démarrage.'),
        'en': ('Use the configuration file that was found?',
               'File: ${SOURCE}\n.\n${ETAT}\n.\nYes: the assistant only asks the questions the file does not answer; the '
               'rest of the file (storage, directory, secrets…) is applied at first boot.')},
        None, None, 'true'),
    'source': ('select', {
        'fr': ('Charger un fichier de configuration ?',
               'Un fichier kstore-config (créé avec l\'appli kstore-config ou exporté d\'un autre kstore) pré-remplit '
               'l\'installation. Support amovible : clé USB ou CD dont le volume s\'appelle KSTORE-CFG, fichier '
               'kstore-config.yaml à la racine, à insérer maintenant. URL : https (certificat vérifié) ou http, téléchargée après les questions du réseau de management.'),
        'en': ('Load a configuration file?',
               'A kstore-config file (created with the kstore-config application or exported from another kstore) '
               'prefills the installation. Removable media: USB key or CD whose volume is named KSTORE-CFG, file '
               'kstore-config.yaml at its root, to insert now. URL: https (certificate verified) or http, downloaded after the management network questions.')},
        ['none', 'media', 'url'], {'fr': ['Non, répondre aux questions', 'Support amovible (KSTORE-CFG)', 'URL (https)'],
                                   'en': ['No, answer the questions', 'Removable media (KSTORE-CFG)', 'URL (https)']}, 'none'),
    'url': ('string', {
        'fr': ('URL du fichier de configuration :', 'Exemple : https://deploiement.example.org/kstore-config.yaml '
               '(certificat vérifié par les autorités publiques de Debian ; http:// accepté). Vide : retour.'),
        'en': ('Configuration file URL:', 'Example: https://deploy.example.org/kstore-config.yaml (certificate '
               'checked against the Debian public authorities; http:// accepted). Empty: back.')}, None, None, ''),
    'passphrase': ('password', {
        'fr': ('Phrase de passe des secrets du fichier :',
               'Le fichier contient des secrets chiffrés (TOTP, mots de passe…). Sans la phrase de passe, laissez vide : '
               'le fichier sera alors refusé au premier démarrage.'),
        'en': ('Passphrase of the file secrets:',
               'The file contains encrypted secrets (TOTP, passwords…). Without the passphrase, leave empty: the file '
               'will then be refused at first boot.')}, None, None, ''),
    'net_iface': ('select', {
        'fr': ('Carte réseau de management :', 'Carte qui porte l\'interface web de kstore.'),
        'en': ('Management network card:', 'Card that carries the kstore web interface.')}, None, None, ''),
    'net_mode': ('select', {
        'fr': ('Adresse de management :', 'DHCP : adresse attribuée par le réseau. Fixe : adresse saisie (recommandé pour un serveur de stockage).'),
        'en': ('Management address:', 'DHCP: address given by the network. Static: address entered by hand (recommended for a storage server).')},
        ['dhcp', 'static'], {'fr': ['DHCP', 'Adresse IP fixe'], 'en': ['DHCP', 'Static IP address']}, 'static'),
    'net_vlan': ('string', {
        'fr': ('VLAN de management (vide : aucun) :', 'Numéro 1 à 4094 si le port du commutateur est en mode trunk.'),
        'en': ('Management VLAN (empty: none):', 'Number 1 to 4094 if the switch port is a trunk.')}, None, None, ''),
    'net_address': ('string', {
        'fr': ('Adresse IP et préfixe :', 'Exemple : 192.0.2.20/24'),
        'en': ('IP address and prefix:', 'Example: 192.0.2.20/24')}, None, None, ''),
    'net_gateway': ('string', {
        'fr': ('Passerelle :', 'Routeur du réseau de management.'),
        'en': ('Gateway:', 'Router of the management network.')}, None, None, ''),
    'net_dns': ('string', {
        'fr': ('Serveurs DNS :', 'Une ou plusieurs adresses séparées par des espaces.'),
        'en': ('DNS servers:', 'One or more addresses separated by spaces.')}, None, None, ''),
    'hostname': ('string', {
        'fr': ('Nom de la machine :', 'Minuscules, chiffres et tirets, 15 caractères au plus (limite NetBIOS), commence par une lettre.'),
        'en': ('Machine name:', 'Lowercase letters, digits and dashes, 15 characters at most (NetBIOS limit), starts with a letter.')},
        None, None, 'kstore'),
    'disk': ('select', {
        'fr': ('Disque système :', 'Disque qui reçoit le système (entièrement effacé). Les autres disques restent pour les données.'),
        'en': ('System disk:', 'Disk that receives the system (entirely erased). The other disks stay for data.')}, None, None, ''),
    'disk2': ('select', {
        'fr': ('Miroir du disque système (RAID 1) :', 'Second disque, de même taille ou plus grand, entièrement effacé : le système reste '
               'démarrable si un des deux disques tombe en panne.'),
        'en': ('System disk mirror (RAID 1):', 'Second disk, same size or larger, entirely erased: the system keeps booting if one '
               'of the two disks fails.')}, None, None, ''),
    'password': ('password', {
        'fr': ('Mot de passe du compte admin :', 'Compte kstore-admin de l\'interface web (et compte console kstore-ops). 12 caractères '
               'minimum. Le code TOTP est enrôlé à la première connexion.'),
        'en': ('Admin account password:', 'kstore-admin account of the web interface (and kstore-ops console account). 12 characters '
               'minimum. The TOTP code is enrolled at first sign-in.')}, None, None, ''),
    'password_again': ('password', {
        'fr': ('Confirmez le mot de passe :', 'Saisissez-le une seconde fois.'),
        'en': ('Confirm the password:', 'Type it a second time.')}, None, None, ''),
    'recap': ('boolean', {
        'fr': ('Installer kstore ?', '${R1}\n.\n${R2}\n.\n${R3}\n.\n${R4}\n.\n${R5}\n.\nLes disques indiqués seront ENTIÈREMENT EFFACÉS. Non : choisir à nouveau les disques.'),
        'en': ('Install kstore?', '${R1}\n.\n${R2}\n.\n${R3}\n.\n${R4}\n.\n${R5}\n.\nThe disks listed will be ENTIRELY ERASED. No: choose the disks again.')},
        None, None, 'true'),
    'error': ('error', {
        'fr': ('Réponse refusée', '${MSG}'), 'en': ('Answer refused', '${MSG}')}, None, None, None),
    'done': ('note', {
        'fr': ('Installation terminée', 'kstore redémarre. Interface d\'administration :\n.\n  ${URL}\n.\n${COMPTE}'),
        'en': ('Installation complete', 'kstore restarts. Administration interface:\n.\n  ${URL}\n.\n${COMPTE}')},
        None, None, None),
}


def bloc(nom, typ, titre, expl, choix_c, choix, defaut):
    lignes = [f'Template: {nom}', f'Type: {typ}']
    if choix_c:
        lignes.append('Choices-C: ' + ', '.join(c.replace(',', '\\,') for c in choix_c))
    if choix is not None:
        lignes.append('Choices: ' + ', '.join(c.replace(',', '\\,') for c in choix))
    elif typ == 'select':
        lignes.append('Choices: ${CHOIX}')
    if defaut is not None:
        lignes.append(f'Default: {defaut}')
    lignes.append(f'Description: {titre}')
    for ligne in (expl.split('\n') if expl else []):
        lignes.append(' ' + ligne)
    return '\n'.join(lignes) + '\n'


def main(sortie):
    out = ['# Généré par iso/setup/textes.py : ne pas éditer à la main.\n',
           bloc('kstore/title', 'title', 'Installation de kstore / kstore installation', '', None, None, None),
           bloc('kstore/language', 'select', 'Langue / Language :',
                'Langue de l\'installation et du système installé.\nInstallation and system language.',
                ['fr', 'en'], ['Français', 'English'], 'fr')]
    for langue in ('fr', 'en'):
        for nom, (typ, txt, choix_c, choix, defaut) in Q.items():
            titre, expl = txt[langue]
            out.append(bloc(f'kstore-{langue}/{nom}', typ, titre, expl, choix_c,
                            choix[langue] if choix else None, defaut))
    with open(sortie, 'w', encoding='utf-8') as f:
        f.write('\n'.join(out))


if __name__ == '__main__':
    main(sys.argv[1])
