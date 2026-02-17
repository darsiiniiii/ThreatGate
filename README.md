# 🛡️ ThreatGate AI — Crypto Wallet Firewall

> **Pre-signature transaction interceptor with AI-powered risk scoring**  
> Built at hackathon by Team Yoboshi · Tarun Srinivasan

![ThreatGate Banner](https://img.shields.io/badge/ThreatGate-AI%20Powered-00DCFF?style=for-the-badge&logo=ethereum)
![Accuracy](https://img.shields.io/badge/Model%20Accuracy-86.7%25-00E5A0?style=for-the-badge)
![Transactions](https://img.shields.io/badge/Training%20Data-10%2C000%20Transactions-7B61FF?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-white?style=for-the-badge)

---

## 🚨 The Problem

**$3.8 billion** was drained from crypto wallets in 2023 alone. Most victims lost everything by clicking **one button** — a MetaMask signing prompt they didn't understand.

Existing solutions warn users **after** they've already signed. ThreatGate stops attacks **before** the signature.

---

## ✅ What ThreatGate Does

ThreatGate is a Chrome browser extension + AI backend that:

- **Intercepts** every MetaMask transaction *before* it's signed
- **Scores** it 0–100 using 10 risk signals trained on 10,000 real transactions
- **Explains** the risk in plain English (not just "DANGER")
- **Blocks** dangerous transactions with a mandatory 5-second cooling delay
- **Checks** contracts against live GoPlus threat intelligence in real time

---

## 🏗️ Architecture

```
Browser (Chrome Extension)
    ↓  intercepts window.ethereum.request()
    ↓  sends transaction data
Flask Backend (Python)
    ↓  risk_engine.py — 10-signal scorer
    ↓  abi_decoder.py — hex → plain English
    ↓  GoPlus API    — live threat intel
    ↓  returns: score, verdict, flags
Chrome Extension
    ↓  shows ThreatGate overlay
    ↓  user: BLOCK or proceed (with 5s delay)
```

---

## 🤖 AI Risk Engine

The risk engine scores transactions using **10 signals** tuned on a dataset of 10,000 blockchain transactions:

| Signal | Weight | Why It Matters |
|--------|--------|----------------|
| Function name risk | Up to 35pts | `delegatecall`, `setApprovalForAll` used in 90% of attacks |
| Unlimited approval | +30pts | Allows contract to drain ALL tokens forever |
| Contract age | Up to 30pts | Dangerous contracts avg 7 days old vs 783 days for safe |
| Prior victims | Up to 55pts | Key differentiator — DANGEROUS avg 397 victims |
| URL phishing match | Up to 35pts | Catches metamask-secure.net style domains |
| URL similarity score | Up to 20pts | Detects typosquatting (uniswap-app.net vs uniswap.org) |
| Bytecode verification | +15pts | Unverified contracts = hidden malicious code |
| GoPlus live intel | +50pts | Real-time honeypot and blacklist detection |
| TX value | Up to 20pts | High ETH transfers need extra scrutiny |
| Prior interactions | +8pts | First-time contract = higher risk |

### Model Performance (10,000 transaction dataset)

```
Overall Accuracy: 86.7%

DANGEROUS  [███████████████████░] 99.8%  ← almost never misses an attack
MODERATE   [███████████░░░░░░░░░] 56.4%  ← conservative (flags as dangerous if unsure)
SAFE       [████████████████████] 100.0% ← never wrongly blocks a safe transaction
```

> **Key insight:** Our model has 0 false negatives on SAFE transactions — it never wrongly blocks a legitimate user. When uncertain, it errs toward caution.

---

## 🔴 Live Demo Scenarios

With the backend running (`python app.py`):

| Scenario | URL | Expected |
|----------|-----|----------|
| Safe transaction | `localhost:5000/demo/safe` | Score 0, SAFE |
| Moderate risk | `localhost:5000/demo/warning` | Score 45, MODERATE |
| Dangerous attack | `localhost:5000/demo/danger` | Score 100, DANGEROUS |

---

## 🌐 Real-World Integration

ThreatGate is built on the same architecture as production crypto security tools:

- **GoPlus Security API** — Live threat intelligence used by major wallets and DEXes
- **MetaMask Snaps ready** — Our `window.ethereum` interception maps directly to MetaMask Snaps SDK
- **Web3.py** — Backend can connect to real Ethereum nodes via Infura/Alchemy
- **ABI Decoder** — Decodes real on-chain function selectors (same as Etherscan)

To connect to real Ethereum mainnet, add to `.env`:
```
INFURA_URL=https://mainnet.infura.io/v3/YOUR_KEY
```

---

## 🚀 Getting Started

### Prerequisites
- Python 3.11+
- Chrome browser
- MetaMask extension

### Installation

```bash
# Clone the repo
git clone https://github.com/darsiiniiii/ThreatGate.git
cd ThreatGate

# Create virtual environment
python -m venv venv
venv\Scripts\activate  # Windows
source venv/bin/activate  # Mac/Linux

# Install dependencies
cd backend
pip install flask flask-cors requests python-dotenv

# Add your GoPlus API key
echo "GOPLUS_KEY=your_key_here" > .env

# Start the backend
python app.py
```

### Load Chrome Extension

1. Open Chrome → `chrome://extensions`
2. Enable **Developer Mode**
3. Click **Load Unpacked** → select the `extension/` folder
4. Pin ThreatGate to your toolbar

### Evaluate the Model

```bash
python train.py
```

---

## 📁 Project Structure

```
ThreatGate/
├── backend/
│   ├── app.py              # Flask API server
│   ├── risk_engine.py      # 10-signal risk scorer (tuned on 10k dataset)
│   ├── abi_decoder.py      # Hex function decoder
│   ├── train.py            # Model evaluator
│   └── training_data.json  # 10,000 transaction training dataset
├── extension/
│   ├── manifest.json       # Chrome extension config
│   ├── content.js          # Transaction interceptor
│   └── popup.html          # Extension popup UI
└── README.md
```

---

## 🔒 Security Notes

- Never commit your `.env` file (API keys)
- The backend runs locally — no transaction data leaves your machine
- GoPlus API calls are read-only — they never modify transactions

---

## 🗺️ Roadmap

- [ ] MetaMask Snaps integration for native wallet support
- [ ] ML model trained on Chainabuse's 50,000+ scam reports
- [ ] Multi-chain support (Polygon, BSC, Avalanche)
- [ ] Browser extension store publication
- [ ] Real-time community threat reporting

---

## 👥 Team

Built with ❤️ by **Team Yoboshi**

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.
