# PhishGuard – Intelligent Phishing Email Detector

Full-stack cybersecurity web application combining **Flask**, **MySQL**, **NLTK**, **Scikit-learn (TF-IDF + Logistic Regression)**, and a **dark-themed Bootstrap/Chart.js frontend**.

## Quick Setup in VS Code
1. Open the `phishguard` folder in VS Code.
2. Create a virtual environment and install dependencies:
   ```bash
   python -m venv .venv
   source .venv/bin/activate   # On Windows: .venv\Scripts\activate
   pip install -r requirements.txt
   ```
3. Configure environment variables:
   ```bash
   cp .env.example .env
   ```
   Edit `.env` with your MySQL credentials.
4. Set up MySQL database:
   ```bash
   mysql -u root -p < database.sql
   ```
5. Train / verify the ML model:
   ```bash
   python ml/train.py
   ```
6. Start the Flask backend & frontend server:
   ```bash
   python backend/app.py
   ```
   Open `http://localhost:5000` in your browser.
