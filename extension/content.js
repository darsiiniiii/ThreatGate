(function() {
  if (!window.ethereum) return;

  const originalRequest = window.ethereum.request.bind(window.ethereum);

  window.ethereum.request = async function(args) {
    if (args.method === "eth_sendTransaction" || args.method === "eth_signTypedData_v4") {
      const txData = args.params[0];
      try {
        const response = await fetch("http://localhost:5000/analyze", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({
            contract: txData.to,
            amount: parseInt(txData.value || "0x0", 16) / 1e18,
            function: txData.data?.slice(0, 10) || "",
            url: window.location.href
          })
        });
        const result = await response.json();
        if (result.verdict !== "SAFE") {
          const ok = await showOverlay(result);
          if (!ok) throw new Error("ThreatGate: Transaction blocked by user.");
        }
      } catch(e) {
        if (e.message.includes("blocked")) throw e;
        console.warn("ThreatGate offline — proceeding.");
      }
    }
    return originalRequest(args);
  };

  async function showOverlay(result) {
    return new Promise((resolve) => {
      const div = document.createElement("div");
      div.id = "threatgate-overlay";
      const color = result.verdict === "DANGER" ? "#FF4560" : "#FFB800";
      const icon = result.verdict === "DANGER" ? "🚨" : "⚠️";
      div.innerHTML = `
        <div style="position:fixed;inset:0;z-index:999999;background:rgba(0,0,0,0.85);
          display:flex;align-items:center;justify-content:center;backdrop-filter:blur(6px)">
          <div style="background:#111827;border:2px solid ${color};border-radius:16px;
            padding:2rem;max-width:420px;width:90%;text-align:center;color:white;font-family:system-ui">
            <div style="font-size:3rem">${icon}</div>
            <h2 style="color:${color};margin:0.5rem 0">THREATGATE: ${result.verdict}</h2>
            <p style="color:#888;font-size:0.9rem;margin-bottom:1rem">
              Risk Score: <strong style="color:${color}">${result.score}/100</strong>
            </p>
            <div style="text-align:left;margin-bottom:1.5rem">
              ${result.flags.map(f => `<div style="background:#1f2937;border-radius:6px;
                padding:0.5rem 0.75rem;margin:0.3rem 0;font-size:0.8rem;color:#aaa">${f}</div>`).join("")}
            </div>
            <div style="display:flex;gap:0.75rem">
              <button id="tg-block" style="flex:1;padding:0.7rem;background:#FF4560;
                color:white;border:none;border-radius:8px;font-weight:700;cursor:pointer">
                🛡️ BLOCK TRANSACTION
              </button>
              <button id="tg-allow" style="flex:1;padding:0.7rem;background:#1f2937;
                color:#888;border:1px solid #333;border-radius:8px;font-weight:700;cursor:pointer">
                Proceed Anyway
              </button>
            </div>
          </div>
        </div>`;
      document.body.appendChild(div);

      if (result.verdict === "DANGER") {
        const allowBtn = document.getElementById("tg-allow");
        allowBtn.disabled = true;
        allowBtn.style.opacity = "0.4";
        let countdown = 5;
        allowBtn.textContent = `Wait ${countdown}s...`;
        const timer = setInterval(() => {
          countdown--;
          if (countdown <= 0) {
            clearInterval(timer);
            allowBtn.disabled = false;
            allowBtn.style.opacity = "1";
            allowBtn.textContent = "I understand the risk, proceed";
          } else {
            allowBtn.textContent = `Wait ${countdown}s...`;
          }
        }, 1000);
      }

      document.getElementById("tg-block").onclick = () => { div.remove(); resolve(false); };
      document.getElementById("tg-allow").onclick = () => { div.remove(); resolve(true); };
    });
  }
})();