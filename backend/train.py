import json, os

RISKY_FUNCTIONS = {
    "delegatecall": 35, "setApprovalForAll": 30, "transferOwnership": 30,
    "claimAirdrop": 25, "multicall": 20, "execute": 20, "permit": 15,
    "approve": 12, "mint": 10, "safeTransferFrom": 8,
    "transfer": 3, "swap": 3, "deposit": 3, "vote": 2,
}
PHISHING_KEYWORDS = ["metamask-secure","metamask-airdrop","uniswap-claim","opensea-free","compound-app","lido-stake","airdrop","claim-reward","free-nft"]
SAFE_DOMAINS = ["uniswap.org","opensea.io","aave.com","compound.finance","lido.fi","curve.fi","1inch.io","etherscan.io"]

def fast_score(item):
    s = 0
    fn = item.get("function","")
    url = item.get("url","") or ""
    amount = item.get("amount", 0)
    age = item.get("contract_age_days")
    verified = item.get("bytecode_verified")
    prior = item.get("prior_interactions")
    victims = item.get("prior_victims", 0)
    approval = item.get("approval_amount", 0)
    url_sim = item.get("url_similarity_score", 0)

    s += RISKY_FUNCTIONS.get(fn, 8)

    MAX_UINT = 2**256 - 1
    if approval and approval >= MAX_UINT * 0.99:
        s += 30

    if amount > 5.0: s += 20
    elif amount > 1.0: s += 15
    elif amount > 0.1: s += 5

    url_lower = url.lower()
    is_phish = any(k in url_lower for k in PHISHING_KEYWORDS)
    is_safe = any(d in url_lower for d in SAFE_DOMAINS)
    if is_phish: s += 35
    elif not is_safe and url_sim > 0.7: s += 20
    elif not is_safe and url_sim > 0.5: s += 10

    if age is not None:
        if age < 7: s += 30
        elif age < 30: s += 12
        elif age < 90: s += 4

    if verified == 0: s += 15
    if prior is not None and prior == 0: s += 8

    if victims > 100: s += 55
    elif victims > 10: s += 35
    elif victims > 0: s += 10

    s = min(s, 100)
    if s >= 68: v = "DANGEROUS"
    elif s >= 30: v = "MODERATE"
    else: v = "SAFE"
    return v, s

def evaluate_model():
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(here, "training_data.json")
    with open(path) as f:
        data = json.load(f)

    correct = 0
    confusion = {x: {y: 0 for y in ["DANGEROUS","MODERATE","SAFE"]} for x in ["DANGEROUS","MODERATE","SAFE"]}

    for item in data:
        got, sc = fast_score(item)
        exp = item["label"]
        if exp in confusion and got in confusion[exp]:
            confusion[exp][got] += 1
        if got == exp:
            correct += 1

    total = len(data)
    accuracy = correct / total * 100

    print("\n" + "="*55)
    print("  THREATGATE MODEL EVALUATION REPORT")
    print("="*55)
    print(f"  Total samples : {total:,}")
    print(f"  Correct       : {correct:,}")
    print(f"  Wrong         : {total - correct:,}")
    print(f"  Accuracy      : {accuracy:.1f}%")
    print("\n  Confusion Matrix:")
    print(f"  {'':12} | {'Pred DANGER':>12} | {'Pred MOD':>8} | {'Pred SAFE':>9}")
    print(f"  {'-'*50}")
    for actual in ["DANGEROUS", "MODERATE", "SAFE"]:
        d = confusion[actual]["DANGEROUS"]
        m = confusion[actual]["MODERATE"]
        s = confusion[actual]["SAFE"]
        print(f"  Act {actual:9} | {d:>12} | {m:>8} | {s:>9}")
    print("\n  Per-Class Accuracy:")
    for label in ["DANGEROUS", "MODERATE", "SAFE"]:
        tot = sum(confusion[label].values())
        cor = confusion[label][label]
        pct = cor / tot * 100 if tot > 0 else 0
        bar = "█" * int(pct // 5) + "░" * (20 - int(pct // 5))
        print(f"  {label:10} [{bar}] {pct:.1f}%")
    print()

if __name__ == "__main__":
    evaluate_model()
