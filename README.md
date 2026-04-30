# DevSecOps Autonomous Remediation System

AI-powered DevSecOps system that ingests vulnerability issues, coordinates a multi-agent workflow using Google ADK to clone repositories, apply code and dependency fixes, and validate builds automatically.

## Setup

1. Copy `.env.example` to `.env` and add your `GOOGLE_API_KEY`.
2. Ensure you have the dependencies installed:
   ```bash
   pip install -r requirements.txt
   ```
3. Run the system:
   ```bash
   python main.py
   ```
