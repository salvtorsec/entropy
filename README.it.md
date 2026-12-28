# entropy
> **Chunk-based Shannon Entropy Analyzer for Binary & Malware Analysis**

**Language:** [English](README.md) | Italiano

Tool da riga di comando sviluppato in **C** per l'analisi statica di eseguibili e file binari tramite l'entropia di Shannon. Scansiona il target a blocchi per individuare sezioni cifrate, compresse o *packed*, restituendo al termine l'entropia globale del file.

Include inoltre un'implementazione di riferimento in **Python** pensata per mostrare in modo chiaro la traduzione della formula matematica in codice.

---

## Utilizzo rapido

### 1. Utility CLI (`entropy.c`)
Legge il file a chunk di dimensione configurabile (`window_size`), segnala gli intervalli di offset che superano la soglia di entropia (`threshold`) e accumula in un unico passaggio le frequenze dei byte per calcolare l'entropia globale.

```bash
# Compilazione
gcc -O2 entropy.c -o entropy -lm

# Esecuzione
./entropy <filename> [threshold] [window_size]
```

**Argomenti:**
* `<filename>`: Percorso o nome del file da analizzare.
* `[threshold]`: *(Opzionale, default: `6.5`)* Soglia di rilevamento da `0.0` a `8.0`.
* `[window_size]`: *(Opzionale, default: `512`)* Dimensione in byte del singolo chunk di scansione.
  
<p align="center">
  <img src="assets/demo_output.png" alt="entropy CLI output example" width="700">
</p>

### 2. Script di riferimento (`entropy.py`)
Versione didattica focalizzata sulla leggibilità. Calcola l'entropia globale di una stringa o di un file, con commenti che mappano passo-passo i passaggi della formula di Shannon.

```bash
python3 entropy.py [-s "string"] | [-f <filename>]
```

---

## Casi d'uso nella sicurezza informatica

Nell'analisi statica e nel triage iniziale, l'entropia di Shannon è un'euristica rapida per individuare dati offuscati o cifrati e capire subito su quali offset concentrare il reversing:

* **Malware & shellcode analysis:** Individua sezioni *packed*, payload cifrati o costanti crittografiche (come le S-box AES, che avendo 256 byte tutti distinti raggiungono entropia massima) nascoste all'interno di codice legittimo.
* **Ransomware & forensics:** Rileva file compromessi o picchi anomali di entropia nei buffer scritti su disco e in memoria durante attività di cifratura.
* **Network threat hunting:** Segnala traffico di esfiltrazione o tunneling DNS analizzando la casualità di payload e sottodomini.

---

## Analisi pratica sui sample: perché i chunk sono fondamentali

Per dimostrare l'efficacia della scansione a blocchi rispetto a un semplice calcolo globale (e i suoi limiti intrinseci), la cartella `samples/` include lo script `build_samples.sh` che genera e compila 5 artefatti binari innocui (**Baseline**, **AES-256 Staged**, **AES-256 Stageless PE**, **AES-256 Stageless Raw** e un **loader C custom con RC4**), affiancati da un'immagine PNG legittima (`06_shannon_portrait.png`) come test sui falsi positivi.

*(I test sono stati eseguiti adattando `window_size` alla granularità dei diversi sample, riducendo la finestra sui payload più compatti; la scala qualitativa segue gli intervalli: **Bassa** `< 5.0`, **Media** `5.0–6.5`, **Alta** `6.5–7.9`, **Massima** `> 7.9`).*

### Confronto dei risultati

| Artefatto (`samples/`) | Tecnica / Formato | Entropia globale | Picco entropia (chunk) | Esito analisi |
| :--- | :--- | :---: | :---: | :--- |
| **`01_baseline_exec.elf`** | Nessuna (payload `linux/x64/exec` in chiaro) | **Bassa** (`3.0544`) | **Bassa** (`4.4218`) | Nessuna zona supera la soglia critica (`6.5`). |
| **`02_aes256_staged.exe`** | Meterpreter **Staged** + **AES-256** (template PE) | **Bassa** (`1.4749`) | **Media** (`6.1284`) | Lo stager cifrato è molto compatto rispetto all'intero PE: l'entropia globale resta bassissima, ma il chunk del payload emerge nettamente. |
| **`03_aes256_stageless.exe`** | Meterpreter **Stageless** + **AES-256** (template PE) | **Media** (`6.1264`) | **Alta** (`7.5414`) | Anche su un payload voluminoso, header, risorse e padding PE diluiscono la media globale sotto soglia; i chunk isolano subito le sezioni cifrate. |
| **`04_aes256_stageless_raw.bin`** | Stesso payload **Stageless** + **AES-256** in formato **Raw** | **Massima** (`7.9993`) | **Alta** (`7.6793`) | **Tetto teorico:** assenza totale di overhead del contenitore PE; puro ciphertext con distribuzione quasi perfettamente uniforme. |
| **`05_rc4_custom_loader.elf`** | **Loader C custom**: shellcode cifrata in **RC4** (49 B) + decrittazione ed esecuzione su stack (`-z execstack`) | **Bassa** (`4.9777`) | **Bassa** (`4.7679`) | **Limite inferiore dell'entropia:** uno shellcode di soli 49 byte è statisticamente troppo corto per generare un picco anomalo isolato. |
| **`06_shannon_portrait.png`** | Immagine PNG legittima (compressione **DEFLATE**) | **Massima** (`7.9859`) | **Alta** (`7.6490`) | **Falso positivo legittimo:** i dati compressi hanno casualità statistica indistinguibile dalla cifratura AES-256. |

### Cosa dimostra questo test

1. **Diluizione del contenitore (PE/ELF overhead):** Confrontando `04_aes256_stageless_raw.bin` (`7.9993`) e `03_aes256_stageless.exe` (`6.1264`), che contengono lo stesso identico payload cifrato in AES-256, si osserva come l'incapsulamento in un template PE abbassi l'entropia globale sotto la soglia di default (`6.5`) a causa di header, import table e padding `0x00`. L'effetto è ancora più marcato nello *staged* (`02_aes256_staged.exe`, `1.4749` globale vs `6.1284` nel chunk dello stager).
2. **Limite inferiore su payload ultra-compatti (`05_rc4_custom_loader.elf`):** Quando lo shellcode cifrato è estremamente ridotto (solo **49 byte** in RC4 all'interno di un ELF compilato con routine di decrittazione in chiaro ed esecuzione su stack tramite `-z execstack`), **né l'entropia globale (`4.9777`) né la scansione a chunk (`4.7679`) rilevano anomalie**. Su finestre ridotte (es. 64 byte), il massimo teorico scende a "log_2(64) = 6.0" e un campione così breve non basta a saturare i 256 valori di un byte, dimostrando come payload minimalisti possano eludere completamente le euristiche basate sull'entropia.
3. **Il limite dell'entropia come metrica isolata (falsi positivi):** Il test su `06_shannon_portrait.png` (un ritratto di Claude Shannon, `7.9859` globale) dimostra che l'entropia misura la casualità dei byte, non la malevolenza: un flusso compresso con DEFLATE produce valori quasi identici a AES-256, rendendo necessario affiancare sempre l'ispezione di header, sezioni o *magic bytes*.

### Riproduzione dei test

```bash
sudo apt install metasploit-framework
cd samples/
bash build_samples.sh
```

> **Nota di sicurezza:** Tutti i sample eseguibili generati compiono azioni benigne (`echo "hello"` o stager di test), ma verranno comunque segnalati dagli antivirus a causa delle firme note di `msfvenom` e della presenza di stub di decrittazione/esecuzione shellcode su stack eseguibile. Si raccomanda di eseguire i test in una VM isolata o di escludere la directory `samples/` dalla scansione AV.

---

## Fondamenti matematici

L'entropia di Shannon misura la casualità (incertezza) di una sequenza di dati quantificando l'uniformità della distribuzione dei byte: dati strutturati o testo in chiaro producono valori bassi, mentre dati compressi o cifrati tendono al massimo teorico.

Data una sequenza **X** di **N** byte, l'entropia **H(X)** è definita come:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/shannon-entropy_dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/shannon-entropy_light.svg">
    <img alt="Shannon Entropy Formula" src="assets/shannon-entropy_light.svg">
  </picture>
</p>

Dove:
* **xᵢ** rappresenta ciascuno dei **256 possibili valori** di un byte (da `0x00` a `0xFF`).
* **P(xᵢ) = count(xᵢ) / N** è la frequenza relativa con cui il byte **xᵢ** compare nel blocco analizzato.
* **log₂** esprime il risultato in **bit per byte**, delimitando l'output tra **0.0** (tutti i byte identici) e **8.0** (distribuzione perfettamente uniforme). *(Per convenzione, `0 · log₂(0) = 0` per i valori di byte che non compaiono nel blocco).*
