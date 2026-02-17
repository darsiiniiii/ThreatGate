FUNCTION_SIGNATURES = {
    "0xa9059cbb": "transfer(address,uint256)",
    "0x23b872dd": "transferFrom(address,address,uint256)",
    "0x095ea7b3": "approve(address,uint256)",
    "0xa22cb465": "setApprovalForAll(address,bool)",
    "0x1249c58b": "mint()",
    "0x42842e0e": "safeTransferFrom(address,address,uint256)",
    "0xd0e30db0": "deposit()",
    "0x2e1a7d4d": "withdraw(uint256)",
    "0xac9650d8": "multicall(bytes[])",
    "0x5c19a95c": "delegate(address)",
    "0xf2fde38b": "transferOwnership(address)",
    "0x4e71d92d": "claimAirdrop()",
    "0x6a627842": "mint(address)",
    "0x3ccfd60b": "withdraw()",
}

HUMAN_READABLE = {
    "transfer":          "Send tokens to another address",
    "transferFrom":      "Move tokens from one wallet to another",
    "approve":           "Give a contract permission to spend your tokens",
    "setApprovalForAll": "Give a contract permission to transfer ALL your NFTs",
    "mint":              "Create new tokens (may cost ETH)",
    "safeTransferFrom":  "Safely transfer an NFT to another address",
    "deposit":           "Deposit ETH or tokens into a contract",
    "withdraw":          "Withdraw funds from a contract",
    "multicall":         "Execute multiple contract calls at once",
    "delegate":          "Delegate your voting power to another address",
    "transferOwnership": "Transfer full ownership of a contract to another address",
    "claimAirdrop":      "Claim free tokens — verify this is legitimate first",
}

RISK_LEVEL = {
    "transfer":          "LOW",
    "transferFrom":      "MEDIUM",
    "approve":           "MEDIUM",
    "setApprovalForAll": "HIGH",
    "mint":              "MEDIUM",
    "safeTransferFrom":  "LOW",
    "deposit":           "LOW",
    "withdraw":          "LOW",
    "multicall":         "HIGH",
    "delegate":          "MEDIUM",
    "transferOwnership": "HIGH",
    "claimAirdrop":      "HIGH",
}

def decode_function(data_hex):
    if not data_hex or len(data_hex) < 10:
        return {
            "function": "unknown",
            "signature": "unknown",
            "human": "Could not decode this transaction's purpose",
            "risk_level": "UNKNOWN"
        }
    selector = data_hex[:10].lower()
    sig = FUNCTION_SIGNATURES.get(selector, "unknown")
    fn_name = sig.split("(")[0] if sig != "unknown" else "unknown"
    human = HUMAN_READABLE.get(fn_name, "This function's purpose is unknown — proceed with caution")
    risk = RISK_LEVEL.get(fn_name, "UNKNOWN")
    return {
        "function": fn_name,
        "signature": sig,
        "human": human,
        "risk_level": risk
    }