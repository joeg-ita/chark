---
title: "Modello di sicurezza del server chark, e i suoi limiti"
description: "Come chark apre file non fidati, isola le scansioni, protegge chiavi e token e previene le SSRF, e che cosa queste difese non coprono."
---

# Modello di sicurezza

chark apre file che nessuno ha controllato e custodisce le credenziali delle pipeline. Queste sono le sue difese, e ciò che non coprono.

## Credenziali

| Credenziale | Come è conservata |
|---|---|
| Password | argon2id, almeno 12 caratteri. Tentativi limitati: 10 per utente e 50 per indirizzo ogni 15 minuti. |
| API key | 256 bit casuali, di cui nel database c'è solo l'hash. Un solo progetto, nessun ruolo amministrativo, sempre con una scadenza. |
| Sessioni | Token casuale, salvato come hash, 12 ore. Una nuova password o la disabilitazione dell'utente le chiudono. |
| Token git | Cifrati con AES-256-GCM e una chiave fuori dal database. L'API non li restituisce mai. Sono inviati solo al loro host. |
| Webhook | URL e segreto della firma, cifrati come i token git. L'API mostra solo l'host. |

Nessun segreto compare mai in log, errori o audit, e nessun comando ne accetta uno come opzione.

## L'artefatto è ostile

- Limiti su annidamento, dimensione dei file e byte totali fermano le zip bomb. Un `tar` con percorsi che escono dalla directory è rifiutato.
- chark legge i file, non li esegue mai. Non chiama nessuno strumento di build.
- Ogni scansione gira in un processo proprio, con un limite di memoria (`scan.max_memory`): un file che la esaurisce, o che manda in errore un plugin, ferma quella scansione e non il server. Il processo riceve il target, le opzioni e, se serve, il token di quel solo server git o registro; non la password del database, né la chiave dei segreti.
- Ogni scansione ha la sua directory temporanea, eliminata alla fine.

## La rete

- L'API non accetta percorsi del server, e solo tre tipi di indirizzo, tutti `https`: un repository git, un'immagine di un registro e un [webhook](../guida/notifiche.md).
- Cloni e webhook si collegano solo a indirizzi pubblici. Il controllo è sull'IP al momento della connessione, quindi vale anche per redirect e DNS rebinding.
- `git.allowed_hosts`, `images.allowed_hosts` e `webhooks.allowed_hosts` limitano gli host; `enabled: false` nelle stesse sezioni li spegne. Un registro può rimandare a un altro host pubblico per il token e i livelli.
- I livelli di un'immagine si confrontano con i loro digest, e si scrivono come semplici file: niente link, dispositivi o proprietari.
- **I webhook portano dati fuori**: nomi di progetti e target, vulnerabilità e componenti, verso l'host scelto da un `project-admin`. Se è troppo, limita gli host.
- TLS 1.3 usa lo scambio di chiavi ibrido X25519MLKEM768.

## L'interfaccia web

- I nomi nelle pagine vengono dagli artefatti: sono sempre scritti come testo, e la content security policy esegue solo gli script del server, nessuno dentro la pagina.
- La sessione è in un cookie `HttpOnly`, `Secure` e `SameSite=Strict`. Con il cookie, una richiesta che cambia qualcosa è accettata solo dalle pagine del server.
- `web.enabled: false` la spegne.

## La configurazione nel repository

Un `chark.yml` nella directory da scansionare può venire da chi ha scritto quel codice. Per questo `CHARK_API_KEY` non viene inviata a un server indicato solo lì: dai l'indirizzo con `CHARK_SERVER` o `--server`. Per lo stesso motivo il client non segue i redirect.

## Permessi

Ogni rotta dichiara chi può usarla, e un test le confronta tutte con ogni ruolo. Chi non può vedere un progetto riceve `404`, come se non esistesse. Ogni modifica è salvata insieme al suo evento nell'audit, che il database non permette a nessuno di cambiare.

## Cosa non copre

- **Il processo di una scansione non è una sandbox**: ha lo stesso utente del server, e può leggere gli stessi file. Protegge da ciò che un file fa fare a chark per errore, non da chi vi esegue del codice. Il limite di memoria richiede Linux.
- **I plugin esterni non sono isolati**: hanno i permessi del server, nel processo della scansione.
- **Chi amministra il database** può leggere i risultati delle scansioni, e togliere le protezioni dell'audit.
- **Le policy** sono scritte dagli amministratori dei progetti e dai `security-admin`: hanno un limite di tempo, ma usano la CPU del server.
- **`/metrics` non ha autenticazione.**

Per segnalare una vulnerabilità di chark usa una segnalazione privata su GitHub, come indica la [policy di sicurezza](https://github.com/joeg-ita/chark/blob/master/SECURITY.md), e non aprire una issue pubblica con i dettagli. Per controllare che una release sia autentica vedi [Release](installazione.md#releases).
