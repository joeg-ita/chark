# Documentazione di chark

Sorgenti del sito <https://joeg-ita.github.io/chark/>, generato con [MkDocs](https://www.mkdocs.org/) e il tema [Material](https://squidfunk.github.io/mkdocs-material/). Struttura e tema riprendono quelli di [manent](https://github.com/manent-deployer/manent).

```
docs/
├── mkdocs.yml        # configurazione del sito e menu di navigazione
├── requirements.txt  # versioni di MkDocs, del tema e del plugin i18n
├── overrides/        # metadati per i motori di ricerca e per le anteprime dei link
├── social.html       # sorgente dell'immagine di anteprima (content/assets/social.png)
├── content/          # pagine in Markdown: pagina.md (inglese) e pagina.it.md (italiano)
└── site/             # sito generato (non versionato)
```

## Generare il sito

```sh
python3 -m venv docs/.venv
docs/.venv/bin/pip install -r docs/requirements.txt
PATH="$PWD/docs/.venv/bin:$PATH" make docs        # genera docs/site
PATH="$PWD/docs/.venv/bin:$PATH" make docs-serve  # anteprima su http://127.0.0.1:8000/chark/ (DOCS_ADDR per cambiare)
```

La build è `--strict`: un link interno rotto, un'ancora inesistente o una pagina fuori dal menu la fanno fallire.

## Pubblicare

`.github/workflows/docs.yml` genera il sito a ogni push e lo pubblica su GitHub Pages quando il branch è `master`. Va abilitato una volta sola: *Settings → Pages → Source: GitHub Actions*.

## Lingue

- L'inglese è alla radice, l'italiano sotto `/it/`. Ogni pagina ha le due versioni nella stessa directory, con lo stesso nome.
- Il menu (`nav`) è in inglese; le voci in italiano sono in `nav_translations` di `mkdocs.yml`.
- I link tra pagine sono uguali nelle due lingue e puntano al file `.md` senza lingua.
- Un titolo a cui punta un link con ancora ha un id esplicito, uguale nelle due lingue: `## Limits { #limits }`.
- L'output dei comandi resta quello reale del programma, in inglese.

## Motori di ricerca

- Ogni pagina comincia con `title` (20–60 caratteri) e `description` (70–165), diversi da quelli di ogni altra pagina: sono ciò che si legge nei risultati di una ricerca. Li controlla `TestDocsDescriptions`.
- Le pagine di `content/howto` rispondono a una domanda che le persone cercano, con comandi che chiunque può ripetere su un artefatto pubblico; i dettagli restano nelle guide. `pqc-deadlines` e `cbom-tools` dicono la data in cui le fonti sono state lette: chi le cambia rilegge le fonti e aggiorna la data. Le date devono coincidere con i profili di `internal/pqc/profiles`.
- Il titolo usa le parole che una persona cerca (per esempio "Generate a CBOM"), la descrizione dice che cosa si trova nella pagina e non promette nulla che la pagina non dica. Il nome nel menu resta quello di `nav`.
- Google verifica la proprietà del sito con `content/google773c7e45fb9f8326.html`: non va tolto né modificato, nemmeno dopo la verifica. Il codice di Bing va in `extra.verification` di `mkdocs.yml`.
- Se cambia `social.html`, rifare l'immagine dalla radice del repository con Chrome: `google-chrome --headless --hide-scrollbars --window-size=1200,630 --screenshot=docs/content/assets/social.png "file://$PWD/docs/social.html"`.

## Scrivere

- Una pagina nuova va aggiunta a `nav` e scritta in entrambe le lingue (`TestDocsLanguages`).
- Le immagini dell'interfaccia web sono in `content/assets/ui`, uguali per le due lingue. Le rifà `make screenshots`.
- Una guida dice come si fa una cosa; l'elenco completo di comandi, rotte e chiavi sta solo nel riferimento.
- Un esempio si prova prima di scriverlo.
- `guida/cli`, `guida/api` e `operazioni/configurazione` sono verificate dai test Go (`TestDocs…`): devono contenere ogni comando, ogni rotta e la configurazione di `config init` parola per parola.
