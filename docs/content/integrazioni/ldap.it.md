---
title: "Accesso a chark con LDAP e Active Directory"
description: "Collega chark a OpenLDAP o Active Directory: le persone entrano con la loro password e i gruppi della directory assegnano i ruoli."
---

# Directory LDAP

Le persone possono entrare con username e password che hanno in una directory, come OpenLDAP o Active Directory, e ricevere i ruoli dai suoi gruppi.

!!! abstract "Cosa serve"
    L'indirizzo della directory, con TLS · un account che può solo cercare · un `system-admin` **con password** in chark, per quando la directory non risponde

chark è stato provato con OpenLDAP. Active Directory parla lo stesso protocollo ma non è ancora stato provato: verifica la configurazione prima di farci affidamento.

## 1. Configurare il server

=== "OpenLDAP"

    ```yaml title="chark-server.yml"
    auth:
      ldap:
        url: ldaps://ldap.example.com
        bind_dn: cn=chark,ou=services,dc=example,dc=com
        bind_password_file: /etc/chark/ldap-password   # o CHARK_LDAP_BIND_PASSWORD
        user_base: ou=people,dc=example,dc=com
        group_base: ou=groups,dc=example,dc=com
    ```

=== "Active Directory"

    ```yaml title="chark-server.yml"
    auth:
      ldap:
        url: ldaps://dc1.corp.example.com
        bind_dn: CN=chark,OU=Services,DC=corp,DC=example,DC=com
        bind_password_file: /etc/chark/ldap-password
        user_base: DC=corp,DC=example,DC=com
        # Non gli account disabilitati.
        user_filter: (&(objectClass=user)(sAMAccountName={username})(!(userAccountControl:1.2.840.113556.1.4.803:=2)))
        username_attribute: sAMAccountName
        id_attribute: objectGUID
        group_base: DC=corp,DC=example,DC=com
        # Anche i gruppi che contengono un gruppo della persona.
        group_filter: (&(objectClass=group)(member:1.2.840.113556.1.4.1941:={dn}))
    ```

| Chiave | Default | Significato |
|---|---|---|
| `url` | | `ldaps://`, oppure `ldap://` con `start_tls`. Senza TLS viene rifiutato, a meno che la directory sia sulla stessa macchina. |
| `ca_file` | | Certificato dell'autorità, in PEM, se il sistema non la conosce. |
| `bind_dn`, `bind_password_file` | | L'account che cerca. Gli basta leggere. |
| `user_base`, `user_filter` | `(uid={username})` | Dove e come trovare la persona. Il filtro può escludere chi non deve entrare. |
| `username_attribute` | `uid` | Lo username in chark. |
| `id_attribute` | `entryUUID` | Ciò che identifica la persona anche se cambia nome. |
| `group_base`, `group_filter` | `(member={dn})` | Dove e come trovare i gruppi di una persona: `{dn}` è il nome completo, `{username}` quello breve. Senza base non ci sono gruppi. |
| `group_attribute` | `cn` | Il nome del gruppo. `dn` è per il nome completo, se due gruppi hanno lo stesso nome breve. |
| `create_users` | `false` | Crea un utente, senza ruoli propri, per chiunque la directory faccia entrare. |
| `refresh_every` | `15m` | Ogni quanto si rileggono i gruppi di chi ha una sessione. |

`chark-server config validate` controlla i filtri e i file, senza contattare la directory.

## 2. Dire chi può entrare

```sh
chark user create ada --ldap      # ada è lo username nella directory
chark user set-ldap bob           # bob esiste già: qui la sua password viene tolta
```

Con `create_users: true` non serve: restringi `user_filter` alle persone che possono entrare, per esempio con `(memberOf=cn=chark,ou=groups,dc=example,dc=com)`.

## 3. Dare ruoli ai gruppi

```sh
chark -p shop member set-group ldap:developers scanner
chark group set-role ldap:security security-admin
chark group list
```

Le maiuscole dei nomi non contano. [Ruoli per gruppo](../guida/progetti.md#ruoli-per-gruppo) dice come si sommano.

## 4. Verificare

```sh
chark login -u ada                # la password della directory
chark whoami                      # gruppi e ruoli
```

## Cosa sapere

- La password va dal client a chark e da chark alla directory. chark non la conserva e non la scrive nel log.
- Uno username che ha una password in chark non passa mai dalla directory: nessuno, da lì, può prendere il posto di un amministratore locale.
- Anche la directory conta le password sbagliate: il limite di chark è dieci in 15 minuti per username. Se la directory blocca gli account prima, conta il suo.
- Ogni 15 minuti chark cerca di nuovo chi ha una sessione: chi non si trova più viene disconnesso, e i gruppi si aggiornano. Se la directory non risponde non cambia nulla, e le sessioni finiscono con `auth.session_ttl`.
- Con la directory ferma entra solo chi ha una password in chark; le sessioni aperte e le API key funzionano.
- Una persona eliminata e ricreata ha un'identità nuova: serve di nuovo `chark user set-ldap`.
