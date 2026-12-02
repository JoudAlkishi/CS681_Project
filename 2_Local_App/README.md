# Phishing Analysis and Diagram Generation

This project analyzes emails, SMS messages, and URLs using
`openai/gpt-oss-120b` through Groq.

The model returns a prediction, a text explanation, and Mermaid code.
For attack predictions, the system converts the Mermaid code into a PNG
diagram. Benign predictions are displayed without a diagram.

## Analysis Modes

- **Auto (experimental; default in the interface):** The extractor runs
  first. If it finds indicators, prompt B is used; otherwise, prompt A
  is used. This routing rule was inspired by the supplementary URL
  experiment. Auto was not evaluated as a separate study condition,
  and its benefit across email, SMS, and URL inputs has not been established.
- **A:** The prompt includes the input without extracted indicators.
- **B:** The prompt includes the input and extracted indicators.
- **C:** A supplementary study group of selected URLs that were
  reanalyzed using prompt A. It is not a separate prompt or a mode
  for arbitrary new inputs in the interface.

## Project Files

| File or folder | Purpose |
|---|---|
| `app.py` | English Streamlit interface |
| `phishing_text.py` | Indicator extraction, prompts, and model calls |
| `phishing_diagrams.py` | Rendering, syntax repair, fallback images, and study statistics |
| `phishing_pipeline.py` | Connects live text analysis to diagram generation |
| `all_responses.csv` | Stored model responses from the study |
| `requirements.txt` | Python dependencies and their versions |
| `package.json` | Node.js dependency definitions |
| `package-lock.json` | Locked Node.js dependency versions |
| `outputs/` | Outputs from new runs |
| `outputs/live_logs/` | Logs from live analysis |
| `study_outputs/` | Archived outputs copied from the original project |
| `study_outputs/logs/` | Archived rendering logs |
| `study_outputs/statistics/` | Previously generated study statistics |

The archive also contains development tests. Study statistics must use
the designated study run IDs rather than every log in the archive.

Archived logs may contain absolute image paths from the original
project location. These paths are historical records and are not
automatically updated when files are copied.

## Tested Environment

- Windows
- Python 3.14.3
- Node.js 24.21.0
- npm 11.19.0
- Mermaid CLI 12.0.0
- Groq Python package 1.7.0
- Streamlit 1.67.0

The current renderer uses the Windows `mmdc.cmd` executable.
Other operating systems require an adjustment to the executable path.

## First-Time Setup

Open a Command Prompt terminal in the project folder.

### 1. Create and activate a Python environment

```cmd
python -m venv .venv
.venv\Scripts\activate.bat
```

### 2. Install dependencies

```cmd
python -m pip install -r requirements.txt
npm ci
```

Verify that Mermaid CLI is installed:

```cmd
.\node_modules\.bin\mmdc.cmd --version
```

Printing the version confirms that the CLI is installed.
Actual rendering also requires the browser used by Puppeteer.
If rendering reports a missing browser, complete Puppeteer's browser
installation before using diagram generation.

### 3. Configure the Groq API key

Create a Windows user environment variable:

- Name: `GROQ_API_KEY`
- Value: your own Groq API key

Restart VS Code after adding the variable, then activate the environment
again.

Check that the key is available without displaying it:

```cmd
python -c "import os; print('Key found:', bool(os.getenv('GROQ_API_KEY')))"
```

Expected output:

```text
Key found: True
```

Do not include the API key in source code or submission files.

## Start the Interface

From the project folder:

```cmd
.venv\Scripts\activate.bat
python -m streamlit run app.py
```

Open the Local URL printed in the terminal.

1. Select Email, SMS, or URL.
2. Select Auto for experimental automatic mode selection, or choose
   A or B manually. The result shows which prompt mode was used.
   This does not reproduce the original study results.
3. For an email, enter the sender, subject, and body.
4. Enter the message or URL.
5. Click Analyze.

The interface displays the model prediction and explanation.
A diagram is displayed for an attack prediction when rendering succeeds.

Keep the terminal running while using the interface.
Press Ctrl+C in the terminal to stop it.

## Diagram Processing

1. Remove an outer Markdown code fence, if present.
2. Attempt to render the supplied Mermaid code.
3. If rendering fails, request up to three syntax repairs.
4. Attempt to render each repaired version.
5. If the detailed diagram remains unavailable, attempt to display
   a fallback notice image.

The text explanation remains available when diagram rendering fails.
A fallback image does not count as a successfully rendered detailed
diagram.

Logs preserve the original Mermaid code, repair history, and outcome.

## Offline Checks

```cmd
python phishing_pipeline.py --test
python phishing_diagrams.py --test
```

These checks use simulated responses. They do not send real model
requests or perform real diagram rendering.

## Study Results

The CSV contains 660 response rows:

- 345 attack predictions
- 315 benign predictions

Two benign rows contain model-generated Mermaid code.
The application skips rendering for all benign predictions.

| Condition | Attack rows | Direct render | Rendered after repair | Fallback | Failed | Render success |
|---|---:|---:|---:|---:|---:|---:|
| A | 168 | 117 | 42 | 9 | 0 | 94.64% |
| B | 162 | 117 | 36 | 9 | 0 | 94.44% |
| C | 15 | 13 | 1 | 1 | 0 | 93.33% |

Render success measures conversion into a detailed image.
It does not measure classification accuracy or diagram content correctness.

Condition C is supplementary and should be reported separately
from the main A/B comparison.

### Designated study runs

- A and B: `20261116T184219613611Z`
- C: `20261116T193508556538Z`

Keep these archived results separate from new interface trials.
Repeating a model request may produce a different response.

## Limitations and Data Handling

- Predictions and explanations can be incorrect.
- URL analysis uses the URL text and, in mode B, extracted indicators.
  It does not inspect the destination page.
- The model may make claims that are not supported by the input.
- Successful rendering does not guarantee that a diagram is accurate.
- Syntax repair may change diagram content, so semantic review is needed.
- API limits or connection failures can interrupt analysis or repair.
- Live inputs are sent to Groq.
- Live inputs and model outputs are saved in local project logs.

## Sharing the Project

Include the source files, dependency files, this README, and the study
data and results required for the submission.

Do not include:

- `.venv/`
- `node_modules/`
- `__pycache__/`
- API keys or secret files

Dependencies are installed using the setup instructions above.
Review live logs before sharing because they contain submitted inputs.