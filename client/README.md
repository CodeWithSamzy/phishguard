# 🎣 PhishGuard

A phishing detection engine that analyzes URLs and email headers for threats, spoofing, and suspicious patterns.

Built by [CodeWithSamzy](https://github.com/CodeWithSamzy)

---

## ✨ Features

- 🔗 URL phishing analyzer — heuristics, pattern matching & VirusTotal integration
- 📧 Email header analyzer — SPF, DKIM, DMARC & spoofing detection
- 🧠 Risk scoring engine with detailed flag breakdown
- 🕵️ Typosquatting & homoglyph detection
- 📋 Scan history with risk levels
- 📱 Fully mobile responsive
- 🍎 Clean Apple-style UI

---

## 🛠 Tech Stack

**Frontend:** React + TypeScript, Vite, Axios, Lucide React

**Backend:** Node.js + Express + TypeScript, VirusTotal API

**Deployment:** Backend → Railway · Frontend → Netlify

---

## 🚀 Getting Started

### Backend
```bash
cd server
npm install
```

Create `.env` in the server folder:
```env
PORT=5002
VIRUSTOTAL_API_KEY=your_api_key_here
```

```bash
npm run dev
```

### Frontend
```bash
cd client
npm install
npm run dev
```

Open `http://localhost:5173`

---

## 🔐 VirusTotal API

Get a free API key at [virustotal.com](https://www.virustotal.com) — 500 requests/day on the free tier. The tool works without it using static analysis only.

---

## ⚠️ Educational Use Only

This tool is for security awareness and research purposes only.

---

## 📄 License

MIT © [CodeWithSamzy](https://github.com/CodeWithSamzy)