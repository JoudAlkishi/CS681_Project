# Phishing Analysis — Web Application

This folder contains the web deployment version of our phishing
analysis project.

## Live Application

https://phishing-analysis-app-syubv3ncynjztykhkc3pum.streamlit.app/

The application is publicly accessible without signing in.
The GitHub source repository remains private.

## What the Application Does

The application analyzes emails, SMS messages, and URLs using
`openai/gpt-oss-120b` through Groq.

It displays the model's prediction and text explanation.
For attack predictions, it also renders Mermaid code as a PNG diagram.
Benign predictions are displayed without a diagram.

URL analysis uses the URL text only. The destination page is not inspected.

## Analysis Modes

- **A:** Analyze the input without extracted indicators.
- **B:** Analyze the input with extracted indicators.
- **Auto (experimental; default):** Use B when the extractor finds
  indicators; otherwise, use A.

Auto was inspired by the supplementary URL experiment.
It was not evaluated as a separate study condition, and its benefit
across email, SMS, and URL inputs has not been established.

Condition C is a supplementary study group that uses prompt A.
It is not a separate mode in the interface.

## Included Files

| File | Purpose |
|---|---|
| `app.py` | English Streamlit interface and automatic mode selection |
| `phishing_text.py` | Indicator extraction, prompts, and model calls |
| `phishing_pipeline.py` | Connects text analysis to diagram generation |
| `phishing_diagrams.py` | Diagram rendering, repair, fallback, and study-statistics functions |
| `cloud_setup.py` | Prepares Node.js and Mermaid CLI on the cloud server |
| `puppeteer-config.json` | Configures Chromium for rendering on Linux |
| `packages.txt` | System packages installed by Streamlit Community Cloud |
| `requirements.txt` | Python dependencies |
| `package.json` | Node.js dependency definitions |
| `package-lock.json` | Locked Node.js dependency versions |
| `.gitignore` | Excludes dependencies, outputs, study data, and secret files from Git |
| `README.md` | Project description and deployment instructions |

## Deployment on Streamlit Community Cloud

1. Upload this folder's files to the root of a GitHub repository.
2. Connect the repository to Streamlit Community Cloud.
3. Select the repository, its branch, and `app.py` as the main file.
4. Select Python 3.14 in Advanced settings.
5. Add your own Groq API key in Secrets using this format:

```toml
GROQ_API_KEY = "YOUR_OWN_GROQ_API_KEY"
```

6. Deploy the application.
7. To allow access without signing in, make the application public
   in its sharing settings.

Never include an actual API key in source code, GitHub, or submission files.

The deployment uses Linux. System dependencies are listed in
`packages.txt`. At startup, `cloud_setup.py` prepares Node.js 24
and the project's Mermaid CLI dependencies.

On Linux, diagram rendering uses the system Chromium browser
through `puppeteer-config.json`.

The first startup may take several minutes.

## Using the Application

1. Select Email, SMS, or URL.
2. Keep Auto selected, or choose A or B manually.
3. For an email, enter the sender, subject, and body.
4. Enter the message or URL.
5. Click Analyze.

The result displays the prompt mode used, prediction, and explanation.
Attack predictions also display a diagram when rendering succeeds.

## Diagram Processing

1. Remove an outer Markdown code fence, if present.
2. Attempt to render the original Mermaid code.
3. If needed, request up to three syntax repairs and retry rendering.
4. If rendering still fails, attempt to display a fallback notice image.

The text explanation remains available when diagram rendering fails.
A fallback image is not counted as a successful detailed diagram.

## Study Data and Results

The original CSV and archived study outputs are supplied separately in:

`phishing-core-and-study.zip`

That package includes the local interface, core code,
`all_responses.csv`, and `study_outputs/`.

Study data and archived results are not included in this web package.
Use the core-and-study package for reviewing the original study
results or running the study-statistics functions.

## Data Handling and Limitations

- Inputs are sent to Groq for analysis.
- Live inputs and results are saved under `outputs/` on the server.
- These server files are not saved to the visitor's computer.
- Cloud storage should not be treated as a permanent archive.
- Do not submit passwords, API keys, or confidential personal information.
- Model predictions and explanations can be incorrect.
- The model may include claims that are not supported by the input.
- Successful rendering does not guarantee correct diagram content.
- Syntax repair may change diagram content.
- API limits or connection failures may interrupt analysis or repair.

## Verification

The deployed application was checked with:

- A synthetic attack message: prediction, explanation, and diagram displayed.
- A benign message: explanation displayed without a diagram.
- An incognito browser window: public access worked without signing in.

These checks verify basic operation, not overall classification accuracy.