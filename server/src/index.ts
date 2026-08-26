import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import analyzeRoutes from "./routes/analyze.js";
dotenv.config();

const app = express();
const PORT = process.env.PORT || 5002;

app.use(cors({ origin: ["http://localhost:5173", "http://localhost:3000"] }));
app.use(express.json({ limit: "50kb" }));

app.get("/health", (_, res) => {
  res.json({ status: "PhishGuard API is running" });
});

app.use("/api/analyze", analyzeRoutes);

// Only bind a port when running locally / on a traditional host.
// On Vercel, the app is imported as a serverless function instead.
if (!process.env.VERCEL) {
  app.listen(PORT, () => {
    console.log(`🎣 PhishGuard server running on port ${PORT}`);
  });
}

export default app;