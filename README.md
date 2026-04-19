# SOC Autoencoder – Security Operations Center (Cloud Demo)

A joint **Cybersecurity + IT Engineering** research-aligned SOC prototype demonstrating explainable autoencoder-based anomaly detection with a structured Gemma incident report.

## Authorship

- **Cybersecurity Lead (Project Lead):** Hanan – Master's student in Cybersecurity. Responsible for SOC workflow, threat analysis, investigation procedures, remediation guidance, and the structured Gemma report design.
- **IT Engineering Support:** ITC Advanced Engineer. Responsible for backend implementation, PyTorch autoencoder, FastAPI service, SQL Server persistence, Streamlit dashboard, and deployment.

This public cloud demo presents the dashboard layer of the project using pre-generated demonstration data. The full research system is maintained privately.

## Demo scope

This cloud build intentionally excludes runtime dependencies that cannot run on Streamlit Community Cloud:

- No backend API
- No SQL Server
- No Ollama / Gemma LLM runtime

The full production project uses:

- FastAPI backend
- PyTorch autoencoder
- SQL Server persistence
- Local Ollama `gemma4:e4b` for Gemma forensic reports

## Dashboard features

- Service status metrics
- Threat cluster analysis (bubble view)
- Severity overview (donut chart)
- Alert port distribution
- Gemma forensic report with structured sections:
  - THREAT SUMMARY
  - LIKELY CAUSE
  - ATTACKER ORIGIN
  - TARGET SYSTEM
  - INVESTIGATION RECOMMENDATION
  - FIX SOLUTION
  - SEVERITY
- Consistent color palette for severity levels, protocols, ports, and IP addresses
- SOC-style dark theme

## Run locally

```bash
pip install -r requirements.txt
streamlit run streamlit_app.py
```

## Deploy to Streamlit Community Cloud

1. Push this folder to a **public GitHub repository** (for example, `SOC-Autoencoder-Dashboard`).
2. Go to [share.streamlit.io](https://share.streamlit.io).
3. Click **New app**.
4. Select:
   - repository: your public demo repo
   - branch: `main`
   - main file: `streamlit_app.py`
5. Click **Deploy**.

You will get a public URL similar to:

```
https://<your-app>.streamlit.app
```

## Research alignment

This cloud demo is a proof-of-concept visualization layer of a larger research prototype. The full research system is developed privately and covers log preparation, autoencoder training, shallow decision-tree rule extraction, SOC-oriented dashboard integration, and Gemma-based structured explanation.

