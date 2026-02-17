from abi_decoder import decode_function
from flask import Flask, request, jsonify
from flask_cors import CORS
from risk_engine import score_transaction

app = Flask(__name__)
CORS(app)

recent_transactions = []

DEMO_SCENARIOS = {
    "safe": {
        "contract_address": "0xabcdef1234567890",
        "amount_eth": 0.01,
        "function_name": "transfer",
        "url": "https://uniswap.org"
    },
           "warning": {
        "contract_address": "0x9876543210fedcba",
        "amount_eth": 1.5,
        "function_name": "setApprovalForAll",
        "url": "https://app.unknown-dex.fi"
    },   "danger": {
        "contract_address": "0x00000000219ab540356cbb839cbe05303d7705fa",
        "amount_eth": 99999,
        "function_name": "setApprovalForAll",
        "url": "https://metamask-airdrop.com"
    }
}

@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json()
    contract = data.get("contract", "")
    amount   = float(data.get("amount", 0))
    fn_name  = data.get("function", "")
    url      = data.get("url", None)
    result = score_transaction(contract, amount, fn_name, url)
    recent_transactions.insert(0, {**data, **result})
    recent_transactions[:] = recent_transactions[:50]
    return jsonify(result)

@app.route("/demo/<scenario>")
def demo(scenario):
    data = DEMO_SCENARIOS.get(scenario, DEMO_SCENARIOS["safe"])
    return jsonify(score_transaction(**data))

@app.route("/transactions")
def transactions():
    return jsonify(recent_transactions)

@app.route("/health")
def health():
    return jsonify({"status": "ThreatGate engine online ✅"})
@app.route("/decode", methods=["POST"])
def decode():
    data = request.get_json()
    hex_data = data.get("data", "")
    return jsonify(decode_function(hex_data))
if __name__ == "__main__":
    app.run(port=5000, debug=True)

