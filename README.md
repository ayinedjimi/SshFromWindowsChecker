# 🚀 SshFromWindowsChecker


**Auteur**: Ayi NEDJIMI
**Version**: 1.0
**Date**: 2025-10-20

## 📋 Description

SshFromWindowsChecker est un outil d'audit pour OpenSSH sur Windows. Il analyse la configuration du serveur et du client OpenSSH, verifie les cles SSH, les permissions des fichiers et identifie les problemes de securite potentiels.


## ✨ Fonctionnalites

- **Scan complet**: Enumeration de tous les fichiers SSH dans C:\ProgramData\ssh, C:\Windows\System32\OpenSSH et %USERPROFILE%\.ssh
- **Analyse de configuration**: Lecture de sshd_config et ssh_config
- **Verification des cles**: Detection des cles host (ssh_host_*_key), cles privees et publiques
- **Audit de permissions**: Verification des ACL sur les fichiers sensibles
- **Detection de problemes**: Identification des configurations dangereuses (PermitRootLogin, PasswordAuthentication)
- **Export CSV**: Sauvegarde des resultats avec encodage UTF-8 BOM
- **Logging**: Journalisation dans %TEMP%\WinTools_SshFromWindowsChecker_log.txt


## Compilation

### Prerequis

- Visual Studio 2019 ou superieur avec outils C++
- Windows SDK 10.0 ou superieur

### Commande de compilation

Executer `go.bat` depuis un "Developer Command Prompt for VS":

```batch
go.bat
```

Ou compiler manuellement:

```batch
cl.exe /EHsc /W4 /O2 /D UNICODE /D _UNICODE ^
    SshFromWindowsChecker.cpp ^
    /link ^
    comctl32.lib advapi32.lib user32.lib gdi32.lib ^
    /OUT:SshFromWindowsChecker.exe
```


## 🚀 Utilisation

1. Lancer `SshFromWindowsChecker.exe` (idealement avec privileges administrateur)
2. Cliquer sur "Scanner SSH" pour analyser la configuration OpenSSH
3. Consulter les resultats dans le tableau
4. Verifier les fichiers marques avec "ATTENTION" ou "CRITIQUE"
5. Cliquer sur "Exporter CSV" pour sauvegarder les resultats


## Colonnes du ListView

| Colonne | Description |
|---------|-------------|
| **Fichier** | Chemin complet du fichier |
| **Type** | Type de fichier (Configuration, Cle privee, Cle publique, etc.) |
| **Taille** | Taille du fichier (o, Ko, Mo) |
| **Permissions** | Statut des permissions (OK/ATTENTION) |
| **Notes** | Observations de securite |


## Types de fichiers detectes

- **Configuration serveur**: sshd_config
- **Configuration client**: ssh_config
- **Cle privee hote**: ssh_host_*_key
- **Cle publique hote**: ssh_host_*_key.pub
- **Cles autorisees**: authorized_keys
- **Hotes connus**: known_hosts
- **Cles privees utilisateur**: id_rsa, id_ed25519, etc.
- **Fichiers log**: *.log


## Alertes de securite

### Critiques
- **Cle privee trop accessible**: Une cle privee a des permissions trop permissives

### Avertissements
- **Root login active**: PermitRootLogin yes dans sshd_config
- **Auth par mot de passe active**: PasswordAuthentication yes dans sshd_config
- **Permissions trop permissives**: Fichier accessible a Everyone ou Users


## 🔌 APIs Win32 utilisees

- **advapi32.lib**: GetNamedSecurityInfo, ConvertSecurityDescriptorToStringSecurityDescriptor
- **comctl32.lib**: ListView (LVS_REPORT)
- **File I/O**: FindFirstFile, FindNextFile, GetFileAttributesEx


## Architecture

- **Monolithique**: Un seul fichier .cpp
- **Unicode**: Support complet UNICODE/UTF-16
- **Threading**: std::thread pour scan asynchrone
- **RAII**: Classe AutoHandle pour gestion automatique des handles
- **Mutex**: Protection des acces concurrents a la liste des fichiers


## Format CSV

Le fichier CSV exporte contient:
- En-tete: Fichier;Type;Taille;Permissions;Notes
- Encodage: UTF-8 avec BOM
- Separateur: Point-virgule (;)


## Logs

Les operations sont journalisees dans:
```
%TEMP%\WinTools_SshFromWindowsChecker_log.txt
```

Format: `YYYY-MM-DD HH:MM:SS - Message`


## Emplacements scannes

1. **C:\ProgramData\ssh**: Configuration et cles du serveur OpenSSH
2. **C:\Windows\System32\OpenSSH**: Binaires et configuration systeme
3. **%USERPROFILE%\.ssh**: Configuration et cles de l'utilisateur courant


## Recommandations de securite

- Les cles privees doivent etre accessibles uniquement par leur proprietaire
- Desactiver PermitRootLogin dans sshd_config
- Preferer l'authentification par cle a l'authentification par mot de passe
- Verifier regulierement les cles autorisees (authorized_keys)


## Limitations connues

- Necessite des privileges administrateur pour acceder a certains fichiers
- N'analyse pas les profils de tous les utilisateurs (uniquement l'utilisateur courant)
- La verification des permissions est basique (SDDL)


## 📄 Licence

Outil developpe par Ayi NEDJIMI dans le cadre de la suite WinToolsSuite.


## Support

Pour toute question ou suggestion, consulter la documentation de WinToolsSuite.


- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

---

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>