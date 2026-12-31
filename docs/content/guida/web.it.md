---
title: "Interfaccia web per SBOM, vulnerabilità e crittografia"
description: "Leggi scansioni, vulnerabilità, piano post-quantum ed esiti delle policy nel browser, cerca in tutti i progetti e accetta eccezioni, senza riga di comando."
---

# Interfaccia web

Il server ha delle pagine per il browser in `/ui/`: `https://chark.example.com/ui/`. Mostrano i risultati a chi non usa la riga di comando. I testi delle pagine sono in inglese.

![Le vulnerabilità di una scansione: gravità, componente, versione che le corregge](../assets/ui/vulnerabilities.png)

| Pagina | Cosa ci fai |
|---|---|
| Projects | Target, scansioni, policy, eccezioni e membri dei progetti che puoi vedere. |
| Una scansione | Vulnerabilità, componenti, crittografia, piano post-quantum, esito delle [policy](policy.md), download dei report. |
| Search | [Componenti, vulnerabilità e crittografia](ricerca.md) in tutti i progetti. |
| Trust | [Chi si fida di chi](fiducia.md): chiavi condivise, certificati e l'ordine in cui sostituirli. |
| Policies | Quelle del server. |
| Users, Groups, Audit | Per gli amministratori. |

Accedi con la stessa password, o con quella della [directory](../integrazioni/ldap.md). I ruoli sono gli stessi: ciò che non puoi fare non ha un pulsante, e comunque il server lo rifiuta.

![La pagina di accesso](../assets/ui/login.png)

Con un repository git o un'immagine container la scansione può partire da qui. File e directory si inviano con [`chark scan`](scansioni.md). Chiavi API, documenti VEX e di [contesto](contesto.md), webhook e credenziali git si gestiscono dalla riga di comando.

## Il piano post-quantum

In una scansione, **Post-quantum** dice cosa migrare, entro quando e verso cosa. Le date vengono dai [profili](post-quantum.md). La colonna **Declared** è ciò che il progetto dice della [sua crittografia](contesto.md); dopo una modifica, ricarica la pagina.

**Upgrades** mostra che cosa cambierebbe con [altre versioni](simulazione.md) dei componenti, e propone quali.

![Il piano post-quantum di una scansione](../assets/ui/quantum.png)

## Accettare una violazione

In una scansione, **Policies** elenca le violazioni. **Accept…** chiede perché, per quanti giorni e per quale target, e aggiunge un'[eccezione](policy.md#eccezioni). La violazione resta nell'elenco, come `excepted`.

![L'esito delle policy, con una violazione accettata](../assets/ui/policy.png)

**Exceptions**, nel progetto, le mostra tutte, con il motivo e il giorno in cui scadono. **Remove** fa contare di nuovo la violazione.

![Le eccezioni di un progetto](../assets/ui/exceptions.png)

## L'identity provider { #oidc }

Per accedere con il [provider OIDC](../integrazioni/oidc.md) il server deve conoscere il proprio indirizzo:

```yaml title="chark-server.yml"
web:
  public_url: https://chark.example.com
```

Nel provider, aggiungi `https://chark.example.com/ui/oidc` agli indirizzi di ritorno del client. Senza `public_url` la pagina di accesso chiede solo una password.

## Da sapere

- **Serve `https`**. Il browser conserva la sessione solo da un indirizzo sicuro, o dalla macchina del server stesso (`localhost`).
- La sessione è in un cookie che gli script della pagina non possono leggere, e le richieste di altri siti sono rifiutate. Dura quanto quella della riga di comando, 12 ore.
- Le pagine non caricano nulla da altri siti: funzionano anche senza internet.
- `web.enabled: false` le spegne. L'API e la riga di comando restano uguali.
