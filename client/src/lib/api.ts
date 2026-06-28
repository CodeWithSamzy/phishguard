import axios from "axios";

const api = axios.create({
  baseURL: "/api",
  headers: { "Content-Type": "application/json" },
});

export const analyzeAPI = {
  url: (url: string) => api.post("/analyze/url", { url }),
  email: (headers: string) => api.post("/analyze/email", { headers }),
};

export default api;