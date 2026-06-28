import { Router, Request, Response } from "express";
import { analyzeUrl } from "../utils/urlAnalyzer.js";
import { analyzeEmail } from "../utils/emailAnalyzer.js";
import axios from "axios";
import dotenv from "dotenv";
dotenv.config();

const router = Router();

router.post("/url", async (req: Request, res: Response) => {
  try {
    const { url } = req.body;
    if (!url) { res.status(400).json({ error: "URL is required" }); return; }

    const staticResult = analyzeUrl(url);

    let virusTotal;
    if (process.env.VIRUSTOTAL_API_KEY && process.env.VIRUSTOTAL_API_KEY !== "your_virustotal_api_key_here") {
      try {
        const encoded = Buffer.from(url).toString("base64").replace(/=/g, "");
        const vtRes = await axios.get(`https://www.virustotal.com/api/v3/urls/${encoded}`, {
          headers: { "x-apikey": process.env.VIRUSTOTAL_API_KEY },
          timeout: 8000,
        });
        const stats = vtRes.data?.data?.attributes?.last_analysis_stats;
        if (stats) {
          virusTotal = {
            malicious: stats.malicious || 0,
            suspicious: stats.suspicious || 0,
            harmless: stats.harmless || 0,
            undetected: stats.undetected || 0,
            total: Object.values(stats).reduce((a: number, b) => a + (b as number), 0),
          };
          if (virusTotal.malicious > 0) {
            staticResult.riskScore = Math.min(100, staticResult.riskScore + virusTotal.malicious * 5);
            staticResult.riskLevel = "critical";
          }
        }
      } catch {
        // VirusTotal unavailable — continue with static analysis
      }
    }

    res.json({ ...staticResult, virusTotal });
  } catch (error: any) {
    res.status(500).json({ error: error.message || "Analysis failed" });
  }
});

router.post("/email", async (req: Request, res: Response) => {
  try {
    const { headers } = req.body;
    if (!headers) { res.status(400).json({ error: "Email headers are required" }); return; }
    const result = analyzeEmail(headers);
    res.json(result);
  } catch (error: any) {
    res.status(500).json({ error: error.message || "Analysis failed" });
  }
});

export default router;