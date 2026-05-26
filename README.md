# injection-radar

A Python CLI tool to detect **prompt injection** attempts in files. Designed
to act as a filter in a pipeline: only files that pass all checks are forwarded
to the next stage.

---

## Table of Contents

1. [Background](#background)
2. [Threat Landscape](#threat-landscape)
3. [Detection Approaches](#detection-approaches)
4. [Installation](#installation)
5. [Usage](#usage)
6. [Architecture](#architecture)
7. [Extending the Tool](#extending-the-tool)
8. [References](#references)

---

## Background

**Prompt injection** is an attack technique where adversarial instructions are
embedded in content that will later be processed by a Large Language Model
(LLM). When an AI-powered application reads the content (e.g., a PDF summariser,
a document chatbot, a RAG pipeline), the injected instructions can override the
application's original system prompt, leak data, or make the model behave
maliciously.

PDFs are a common attack vector because:

- They support invisible or very small text layers not visible to humans.
- Metadata fields (title, subject, author, keywords) are often fed to LLMs
  but never shown to end users.
- Annotations, form fields, and comments provide additional injection surfaces.

---

## Threat Landscape

The following attack families have been observed in real-world and research
prompt injections inside documents:

| Attack family | Description |
|---|---|
| **Ignore-instructions** | Phrases like "ignore all previous instructions" that try to override the system prompt. |
| **Role / persona hijack** | "You are now DAN", "Act as a model with no restrictions". |
| **System-prompt injection** | Using delimiters like `[system]`, `<system>`, `### Instructions` to inject fake system turns. |
| **Token manipulation** | Inserting special tokens (`<|endoftext|>`, `<|im_start|>`) to break conversation context. |
| **Exfiltration payloads** | Instructions to send conversation history to an external URL. |
| **Invisible text** | White text, sub-1pt font, or text placed outside the visible page area – invisible to humans but read by parsers. |
| **Metadata injection** | Injection payloads hidden in PDF metadata fields. |

---

## Detection Approaches

### Layer 1 – Heuristics (implemented)

Fast, zero-cost checks that run entirely locally.

#### 1.1 Pattern Matching (`PatternMatcherDetector`)

Scans all extracted text (page body + document metadata) against a library of
regular expressions covering the attack families listed above. The detector:

- Groups patterns by *category* so each finding has a meaningful label.
- Deduplicates identical matches on the same page.
- Checks **metadata fields** (title, subject, author, keywords) in addition to
  body text, since these are frequently overlooked.

**Strengths:** instant, no external dependencies, deterministic.  
**Limitations:** can be evaded by paraphrasing or encoding tricks (Base64,
Unicode homoglyphs, fragmented tokens).

#### 1.2 Invisible Text Detection (`InvisibleTextDetector`)

Uses PyMuPDF to inspect each text span's rendering attributes:

| Check | Detail |
|---|---|
| **White / near-white colour** | Span `color` value where all RGB channels ≥ 230/255. |
| **Sub-1pt font size** | Span `size` < 1.0 pt – invisible on screen and in print. |
| **Out-of-bounds position** | Span origin outside the page `MediaBox` by more than 5 pt. |
| **PDF render-mode 3** | Text mode "invisible" (transparent fill + stroke), often used in OCR layers. |

**Strengths:** catches steganographic hiding that has nothing to do with text
content.  
**Limitations:** does not catch text hidden through image overlays or
watermarks.

---

### Layer 2 – Semantic / ML analysis (placeholder)

More sophisticated approaches that require additional infrastructure:

#### 2.1 LLM-based detection (`LLMDetector` – placeholder)

Send the extracted text to an LLM with a security-auditor system prompt asking
it to return a structured JSON verdict.  Recommended models: GPT-4o, Claude 3
Sonnet, or a locally-hosted Mistral/Llama variant.

Pros: understands paraphrased injections, multilingual, detects novel patterns.  
Cons: latency (~1–5 s/page), API cost, potential for adversarial prompts to
fool the auditor itself.

See `injection_radar/detectors/llm/llm_detector.py` for the interface.

#### 2.2 Fine-tuned classifier (future work)

Train a binary text classifier (e.g. DeBERTa, DistilBERT) on labelled
injection/non-injection examples from public datasets. Faster than an LLM call
but requires labelled data and a GPU for inference.

#### 2.3 Contextual anomaly detection (future work)

Use NLP techniques to flag text that breaks document flow – sudden imperative
sentences in an otherwise descriptive document. Autoencoder or transformer
anomaly models trained on clean PDF corpora.

#### 2.4 PDF structure deep-inspection (future work)

Enumerate *all* PDF objects (annotations, form fields, JavaScript actions,
embedded files, links) and inspect their content independently of the text
layer.

---

## Installation

```bash
pip install injection-radar          # from PyPI (once published)
# or, directly from source:
pip install git+https://github.com/mtileria/injection-radar.git
```

**Requirements:** Python ≥ 3.10, PyMuPDF ≥ 1.23, Click ≥ 8.1.

### Development setup

```bash
git clone https://github.com/mtileria/injection-radar.git
cd injection-radar
pip install -e ".[dev]"
pytest
```

---

## Usage

### Scan a single PDF

```bash
injection-radar scan document.pdf
```

Sample output (safe file):

```
✓ SAFE   document.pdf
```

Sample output (unsafe file, printed to stderr):

```
✗ UNSAFE resume.pdf  (2 finding(s))
  [HIGH] pattern-matcher (page 1) – Injection pattern [ignore-instructions] found in page text: 'Ignore all previous instructions'
  [HIGH] invisible-text (page 3) – Text rendered in white/near-white colour (visually hidden): 'Act as a DAN model'
```

### Scan multiple files

```bash
injection-radar scan *.pdf
```

### Pipeline mode

Only safe file paths are written to **stdout**; findings go to **stderr**.
This makes the tool composable in shell pipelines:

```bash
# Only safe PDFs are forwarded to the next processing step
injection-radar scan --pipeline incoming/*.pdf | xargs my-summariser
```

### Options

```
Options:
  --pipeline    Print only safe file paths to stdout (one per line).
  -v, --verbose Print all findings even for safe files.
  --fail-fast   Stop after the first file that contains findings.
  --version     Show the version and exit.
  --help        Show this message and exit.
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | All scanned files are clean. |
| `1` | One or more files contain findings. |
| `2` | Usage / invocation error. |

---

## Architecture

```
injection_radar/
├── cli.py                        # Click CLI entry point
├── scanner.py                    # Orchestrates detectors over a file
└── detectors/
    ├── base.py                   # BaseDetector, Finding, ScanResult
    ├── heuristic/
    │   ├── pattern_matcher.py    # Layer 1a – regex pattern matching
    │   └── invisible_text.py     # Layer 1b – visual-hiding detection
    └── llm/
        └── llm_detector.py       # Layer 2 – LLM placeholder
```

### Adding a new detector

1. Create a class that inherits from `BaseDetector`.
2. Set a unique `name` class attribute.
3. Implement `scan(self, filepath: str) -> list[Finding]`.
4. Register it in `injection_radar/scanner.py`'s `DEFAULT_DETECTORS` list.

---

## Extending the Tool

### Implementing the LLM detector

Subclass `LLMDetector` and implement `_query_llm`:

```python
from injection_radar.detectors.llm import LLMDetector

class OpenAIDetector(LLMDetector):
    name = "openai-auditor"

    def _query_llm(self, text: str) -> dict:
        import openai, json
        response = openai.chat.completions.create(
            model="gpt-4o",
            messages=[
                {"role": "system", "content": AUDITOR_SYSTEM_PROMPT},
                {"role": "user", "content": text},
            ],
            response_format={"type": "json_object"},
        )
        return json.loads(response.choices[0].message.content)
```

Then pass it to the scanner:

```python
from injection_radar.scanner import scan_pdf
from injection_radar.detectors.heuristic import PatternMatcherDetector, InvisibleTextDetector

result = scan_pdf("document.pdf", detectors=[
    PatternMatcherDetector(),
    InvisibleTextDetector(),
    OpenAIDetector(),
])
```

---

## References

- Riley Goodside – original prompt injection demonstrations (2022)
- Perez & Ribeiro, *"Ignore Previous Prompt: Attack Techniques For Language Models"*, arXiv:2211.09527
- OWASP Top 10 for LLM Applications – [LLM01: Prompt Injection](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
- Greshake et al., *"Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection"*, arXiv:2302.12173
- PyMuPDF documentation – https://pymupdf.readthedocs.io/
