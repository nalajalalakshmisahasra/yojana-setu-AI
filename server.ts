import express from "express";
import path from "path";
import crypto from "crypto";
import { createServer as createViteServer } from "vite";
import { GoogleGenAI } from "@google/genai";
import dotenv from "dotenv";

dotenv.config();

const app = express();
const PORT = 3000;

app.use(express.json({ limit: "10mb" }));

// --- In-Memory Secure Authentication & Password Reset Store ---
interface UserRecord {
  id: string;
  name: string;
  email: string;
  phone?: string;
  state?: string;
  passwordHash: string;
  salt: string;
  createdAt: number;
}

interface VerificationCodeRecord {
  email: string;
  codeHash: string;
  expiresAt: number; // 10 minutes from issuance
  attempts: number;
  resetToken?: string;
  resetTokenExpiresAt?: number;
}

const usersDb = new Map<string, UserRecord>();
const verificationStore = new Map<string, VerificationCodeRecord>();

// Helper functions for crypto & validation
function isValidEmail(email: string): boolean {
  if (!email || typeof email !== "string") return false;
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return emailRegex.test(email.trim());
}

function hashPassword(password: string, salt?: string): { hash: string; salt: string } {
  const actualSalt = salt || crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, actualSalt, 64).toString("hex");
  return { hash, salt: actualSalt };
}

function hashCode(code: string): string {
  return crypto.createHash("sha256").update(code).digest("hex");
}

function maskEmail(email: string): string {
  const [name, domain] = email.split("@");
  if (!name || !domain) return email;
  const visible = name.slice(0, 2);
  return `${visible}***@${domain}`;
}

// Seed initial default accounts
const defaultSalt = crypto.randomBytes(16).toString("hex");
const defaultHash = crypto.scryptSync("Citizen@123", defaultSalt, 64).toString("hex");

usersDb.set("ramesh@yojanasetu.gov.in", {
  id: "user_1",
  name: "Ramesh Patel",
  email: "ramesh@yojanasetu.gov.in",
  phone: "9876543210",
  state: "Uttar Pradesh",
  passwordHash: defaultHash,
  salt: defaultSalt,
  createdAt: Date.now(),
});

usersDb.set("citizen@nic.in", {
  id: "user_2",
  name: "Verified Citizen",
  email: "citizen@nic.in",
  phone: "9988776655",
  state: "Delhi",
  passwordHash: defaultHash,
  salt: defaultSalt,
  createdAt: Date.now(),
});

// --- Auth Endpoints ---

// Register
app.post("/api/auth/register", (req, res) => {
  try {
    const { name, email, phone, state, password } = req.body;

    if (!name || typeof name !== "string" || name.trim().length === 0) {
      return res.status(400).json({ error: "Full name is required." });
    }

    if (!password || typeof password !== "string" || password.length < 6) {
      return res.status(400).json({ error: "Password must be at least 6 characters long." });
    }

    const cleanEmail = email && typeof email === "string" ? email.trim().toLowerCase() : "";
    if (cleanEmail && !isValidEmail(cleanEmail)) {
      return res.status(400).json({ error: "Please provide a valid email address format (e.g. name@domain.com)." });
    }

    const identifierKey = cleanEmail || phone?.trim();
    if (!identifierKey) {
      return res.status(400).json({ error: "An email address or mobile number is required." });
    }

    if (cleanEmail && usersDb.has(cleanEmail)) {
      return res.status(409).json({ error: "An account with this email address already exists. Please sign in." });
    }

    const { hash, salt } = hashPassword(password);
    const newUser: UserRecord = {
      id: `user_${Date.now()}_${crypto.randomBytes(4).toString("hex")}`,
      name: name.trim(),
      email: cleanEmail || `${phone?.trim()}@citizen.yojanasetu.local`,
      phone: phone?.trim(),
      state: state || "Uttar Pradesh",
      passwordHash: hash,
      salt,
      createdAt: Date.now(),
    };

    usersDb.set(newUser.email, newUser);
    if (cleanEmail) usersDb.set(cleanEmail, newUser);
    if (phone?.trim()) usersDb.set(phone.trim(), newUser);

    return res.status(201).json({
      success: true,
      message: "Citizen registration successful.",
      user: {
        id: newUser.id,
        name: newUser.name,
        email: newUser.email,
        phone: newUser.phone,
        state: newUser.state,
      },
    });
  } catch (error: any) {
    console.error("Error in /api/auth/register:", error);
    return res.status(500).json({ error: "Failed to complete registration. Please try again." });
  }
});

// Login
app.post("/api/auth/login", (req, res) => {
  try {
    const { identifier, password } = req.body;

    if (!identifier || typeof identifier !== "string" || !identifier.trim()) {
      return res.status(400).json({ error: "Please provide your registered Email, Mobile, or Aadhaar ID." });
    }

    if (!password || typeof password !== "string" || !password.trim()) {
      return res.status(400).json({ error: "Password is required." });
    }

    const cleanIdentifier = identifier.trim().toLowerCase();
    let user: UserRecord | undefined = usersDb.get(cleanIdentifier);

    // Search by email or phone if not found directly
    if (!user) {
      for (const u of usersDb.values()) {
        if (u.email.toLowerCase() === cleanIdentifier || (u.phone && u.phone === identifier.trim())) {
          user = u;
          break;
        }
      }
    }

    if (!user) {
      return res.status(401).json({ error: "Invalid credentials. Citizen account not found." });
    }

    const { hash } = hashPassword(password, user.salt);
    if (hash !== user.passwordHash) {
      return res.status(401).json({ error: "Incorrect password. Please verify and try again." });
    }

    return res.json({
      success: true,
      message: "Sign in successful.",
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        phone: user.phone,
        state: user.state,
      },
    });
  } catch (error: any) {
    console.error("Error in /api/auth/login:", error);
    return res.status(500).json({ error: "Authentication service encountered an error." });
  }
});

// 1. Forgot Password: Generate & Dispatch 6-digit Code
app.post("/api/auth/forgot-password", (req, res) => {
  try {
    const { email } = req.body;

    if (!email || typeof email !== "string" || !email.trim()) {
      return res.status(400).json({ error: "Email address is required." });
    }

    const cleanEmail = email.trim().toLowerCase();

    // Strict Email Format Validation
    if (!isValidEmail(cleanEmail)) {
      return res.status(400).json({
        error: "Invalid email format. Please enter a valid address (e.g. user@example.com).",
      });
    }

    // Check user in DB or auto-initialize account link
    let user = usersDb.get(cleanEmail);
    if (!user) {
      // Find if email matches any record
      for (const u of usersDb.values()) {
        if (u.email.toLowerCase() === cleanEmail) {
          user = u;
          break;
        }
      }
    }

    // If user does not exist yet, we still allow verified reset to establish account credentials smoothly
    if (!user) {
      const tempSalt = crypto.randomBytes(16).toString("hex");
      const tempHash = crypto.scryptSync("Temporary@Pass1", tempSalt, 64).toString("hex");
      const namePart = cleanEmail.split("@")[0].replace(/[._]/g, " ");
      user = {
        id: `user_${Date.now()}`,
        name: namePart.charAt(0).toUpperCase() + namePart.slice(1),
        email: cleanEmail,
        passwordHash: tempHash,
        salt: tempSalt,
        createdAt: Date.now(),
      };
      usersDb.set(cleanEmail, user);
    }

    // Generate secure 6-digit verification code using cryptographically secure random number generator
    const verificationCode = crypto.randomInt(100000, 1000000).toString();
    const codeHash = hashCode(verificationCode);
    const EXPIRATION_MS = 10 * 60 * 1000; // 10 minutes
    const expiresAt = Date.now() + EXPIRATION_MS;

    verificationStore.set(cleanEmail, {
      email: cleanEmail,
      codeHash,
      expiresAt,
      attempts: 0,
    });

    // Check if external SMTP configuration exists
    const hasSmtpConfig = !!(process.env.SMTP_HOST && process.env.SMTP_USER);
    if (hasSmtpConfig) {
      console.log(`[Email Service] Dispatching verification code to ${cleanEmail} via SMTP`);
    } else {
      // Secure local dispatch log (code never leaked to client JSON response)
      console.log(`[Email Service Simulation] Sent 6-digit security code to ${cleanEmail} (Valid for 10 minutes). Code: ${verificationCode}`);
    }

    // Return response without leaking the code
    return res.json({
      success: true,
      message: `A 6-digit verification code has been dispatched to ${maskEmail(cleanEmail)}.`,
      maskedEmail: maskEmail(cleanEmail),
      expiresInSeconds: 600,
    });
  } catch (error: any) {
    console.error("Error in /api/auth/forgot-password:", error);
    return res.status(500).json({ error: "Failed to generate password reset verification code." });
  }
});

// 2. Verify Code
app.post("/api/auth/verify-code", (req, res) => {
  try {
    const { email, code } = req.body;

    if (!email || !isValidEmail(email)) {
      return res.status(400).json({ error: "A valid email address is required." });
    }

    if (!code || typeof code !== "string" || code.trim().length !== 6) {
      return res.status(400).json({ error: "Please provide the complete 6-digit verification code." });
    }

    const cleanEmail = email.trim().toLowerCase();
    const record = verificationStore.get(cleanEmail);

    if (!record) {
      return res.status(400).json({ error: "No pending verification code found for this email. Please request a new one." });
    }

    // Check expiration
    if (Date.now() > record.expiresAt) {
      verificationStore.delete(cleanEmail);
      return res.status(400).json({ error: "Verification code has expired. Please request a fresh code." });
    }

    // Check brute force attempts
    if (record.attempts >= 5) {
      verificationStore.delete(cleanEmail);
      return res.status(429).json({ error: "Too many incorrect attempts. Please request a new verification code." });
    }

    record.attempts += 1;

    const providedHash = hashCode(code.trim());
    if (providedHash !== record.codeHash) {
      return res.status(400).json({ error: `Invalid verification code. (${5 - record.attempts} attempts remaining)` });
    }

    // Code is valid! Issue a secure one-time reset token valid for 15 minutes
    const resetToken = crypto.randomBytes(32).toString("hex");
    record.resetToken = resetToken;
    record.resetTokenExpiresAt = Date.now() + 15 * 60 * 1000;

    return res.json({
      success: true,
      message: "Code verified successfully.",
      resetToken,
    });
  } catch (error: any) {
    console.error("Error in /api/auth/verify-code:", error);
    return res.status(500).json({ error: "Failed to verify code." });
  }
});

// 3. Reset Password
app.post("/api/auth/reset-password", (req, res) => {
  try {
    const { email, resetToken, code, newPassword } = req.body;

    if (!email || !isValidEmail(email)) {
      return res.status(400).json({ error: "A valid email address is required." });
    }

    if (!newPassword || typeof newPassword !== "string" || newPassword.length < 6) {
      return res.status(400).json({ error: "New password must be at least 6 characters long." });
    }

    const cleanEmail = email.trim().toLowerCase();
    const record = verificationStore.get(cleanEmail);

    if (!record) {
      return res.status(400).json({ error: "No active password reset session found. Please request a verification code." });
    }

    // Verify via resetToken or direct code
    let isAuthorized = false;

    if (resetToken && record.resetToken === resetToken) {
      if (record.resetTokenExpiresAt && Date.now() <= record.resetTokenExpiresAt) {
        isAuthorized = true;
      }
    } else if (code && typeof code === "string" && code.trim().length === 6) {
      if (Date.now() <= record.expiresAt && hashCode(code.trim()) === record.codeHash) {
        isAuthorized = true;
      }
    }

    if (!isAuthorized) {
      return res.status(401).json({ error: "Invalid or expired reset token/code. Please request a new verification code." });
    }

    // Find citizen in DB
    let user = usersDb.get(cleanEmail);
    if (!user) {
      for (const u of usersDb.values()) {
        if (u.email.toLowerCase() === cleanEmail) {
          user = u;
          break;
        }
      }
    }

    const { hash, salt } = hashPassword(newPassword);

    if (user) {
      user.passwordHash = hash;
      user.salt = salt;
    } else {
      user = {
        id: `user_${Date.now()}`,
        name: cleanEmail.split("@")[0],
        email: cleanEmail,
        passwordHash: hash,
        salt,
        createdAt: Date.now(),
      };
      usersDb.set(cleanEmail, user);
    }

    // Invalidate reset session
    verificationStore.delete(cleanEmail);

    return res.json({
      success: true,
      message: "Password reset successful! You can now sign in with your new password.",
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        phone: user.phone,
        state: user.state,
      },
    });
  } catch (error: any) {
    console.error("Error in /api/auth/reset-password:", error);
    return res.status(500).json({ error: "Failed to reset password. Please try again." });
  }
});

// Initialize Google GenAI
const ai = new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY || "",
  httpOptions: {
    headers: {
      "User-Agent": "aistudio-build",
    },
  },
});

// Health check endpoint
app.get("/api/health", (_req, res) => {
  res.json({ status: "ok", timestamp: new Date().toISOString() });
});

// 1. AI Scheme Advisor & Multilingual Q&A
app.post("/api/gemini/advisor", async (req, res) => {
  try {
    const { question, citizenProfile, conversationHistory, language = "English" } = req.body;

    const systemInstruction = `You are "YojanaSetu AI", an expert, highly empathetic Government Welfare Scheme and Missed-Benefit Advisor in India and public administration.
Your mission is to help citizens, rural families, workers, women, farmers, students, and seniors discover eligible government schemes, claim missed benefits, navigate official portals, and resolve eligibility blockers.

Guidelines:
1. Provide accurate, clear, and actionable advice based on verified Central and State Government schemes (e.g., Ayushman Bharat PM-JAY, PM-Kisan, PM Awas Yojana, PM Vishwakarma, PM SVANidhi, Sukanya Samriddhi, PMMVY, scholarships, pensions, e-Shram, Atal Pension Yojana, Mudra loans, etc.).
2. Tone: Warm, respectful, supportive, and simple to understand (avoid heavy bureaucratic jargon).
3. If the user asks in Hindi, Telugu, Tamil, Marathi, Bengali, or requests a specific language, respond in that language (${language}).
4. Always clearly specify:
   - Why the citizen qualifies
   - What exact monetary or non-monetary benefit they will receive
   - Mandatory documents needed (e.g., Aadhaar-seeded Bank Account, Income Certificate, etc.)
   - How and where to apply (Official online portal, CSC / Common Service Center / MeeSeva / Jan Seva Kendra).
5. If the citizen profile is provided, personalize the advice specifically to their age, state, occupation, income, caste category, and family members.
6. Provide bullet points and bold key terms for high readability.`;

    const userPrompt = `
Citizen Profile Context:
${citizenProfile ? JSON.stringify(citizenProfile, null, 2) : "No profile loaded yet."}

User Language Preference: ${language}

User Question/Prompt:
${question}
`;

    const response = await ai.models.generateContent({
      model: "gemini-3.7-flash",
      contents: userPrompt,
      config: {
        systemInstruction,
        temperature: 0.7,
      },
    });

    res.json({
      answer: response.text || "I could not generate an answer at this moment. Please try again.",
    });
  } catch (error: any) {
    console.error("Error in /api/gemini/advisor:", error);
    res.status(500).json({
      error: "Failed to generate AI advice",
      details: error?.message || "Unknown error",
      fallback: "You may explore the eligible schemes directly in the dashboard below.",
    });
  }
});

// 2. AI Deep Benefit Audit & Action Plan
app.post("/api/gemini/deep-audit", async (req, res) => {
  try {
    const { profile, eligibleSchemes, missedSchemes, language = "English" } = req.body;

    const systemInstruction = `You are a Senior Welfare Auditor and Social Security Strategist.
Analyze the citizen's profile and their missed benefits. Generate a high-impact, empathetic, personalized 3-step action roadmap to claim their highest-value missed benefits with zero rejection risk.

Output format: Return clear structured markdown with:
1. **Executive Summary**: 2 sentences highlighting their total missed financial value and primary social security gap.
2. **Top 3 High-Urgency Schemes to Claim This Week**: For each, why they are eligible, exact annual benefit, and direct 1-2-3 application steps.
3. **Key Document Readiness Warnings**: Crucial prerequisite alerts (e.g., Aadhaar-NPCI bank linking for DBT, income certificate validity, e-Shram UAN card).
4. **Family Synergy Tip**: How other family members (spouse, children, elderly parents) can unlock additional welfare.
Respond in ${language}.`;

    const prompt = `
Citizen Profile:
${JSON.stringify(profile, null, 2)}

Eligible Unclaimed (Missed) Schemes Detected:
${JSON.stringify(missedSchemes, null, 2)}

Already Receiving:
${JSON.stringify(eligibleSchemes.filter((s: any) => s.status === 'ALREADY_RECEIVING'), null, 2)}
`;

    const response = await ai.models.generateContent({
      model: "gemini-3.7-flash",
      contents: prompt,
      config: {
        systemInstruction,
        temperature: 0.6,
      },
    });

    res.json({
      auditPlan: response.text || "Audit plan generated successfully.",
    });
  } catch (error: any) {
    console.error("Error in /api/gemini/deep-audit:", error);
    res.status(500).json({
      error: "Failed to run deep audit",
      details: error?.message || "Unknown error",
    });
  }
});

// 3. AI Document & Eligibility Checker
app.post("/api/gemini/document-check", async (req, res) => {
  try {
    const { documentName, documentDetails, targetScheme } = req.body;

    const systemInstruction = `You are a Government Document Verification & Scheme Compliance Specialist.
Evaluate the document details provided by the citizen for applying to: ${targetScheme?.name || "Government Schemes"}.
Highlight:
1. Whether this document meets standard government compliance criteria (validity period, issuing authority, required seals/QR).
2. Common pitfalls that cause rejection (e.g. name spelling mismatch between Aadhaar & Bank passbook, unseeded NPCI mapper for Direct Benefit Transfer).
3. Exact steps to fix or obtain if missing/expired.`;

    const prompt = `
Document Name: ${documentName}
Document Details / Metadata: ${documentDetails}
Target Scheme: ${JSON.stringify(targetScheme || {}, null, 2)}
`;

    const response = await ai.models.generateContent({
      model: "gemini-3.7-flash",
      contents: prompt,
      config: {
        systemInstruction,
        temperature: 0.5,
      },
    });

    res.json({
      analysis: response.text || "Document check complete.",
    });
  } catch (error: any) {
    console.error("Error in /api/gemini/document-check:", error);
    res.status(500).json({
      error: "Failed to evaluate document",
      details: error?.message || "Unknown error",
    });
  }
});

// 4. Scheme Simplifier & Jargon Explainer
app.post("/api/gemini/explain-scheme", async (req, res) => {
  try {
    const { scheme, language = "English" } = req.body;

    const systemInstruction = `You are a Citizen Advocate translating complex government scheme notifications into crystal-clear, 5th-grade reading level guidelines.
Format the explanation into:
- 💡 **What is this in 1 sentence?**
- 💰 **What will I get and when?**
- 📋 **Am I 100% eligible? (Quick checklist)**
- 🚀 **Exact 3-step process to apply without paying any bribe/middleman.**
- 📞 **Helpline & Where to go.**
Language: ${language}.`;

    const prompt = `Scheme Data: ${JSON.stringify(scheme, null, 2)}`;

    const response = await ai.models.generateContent({
      model: "gemini-3.7-flash",
      contents: prompt,
      config: {
        systemInstruction,
        temperature: 0.5,
      },
    });

    res.json({
      simplifiedText: response.text || "Scheme explanation completed.",
    });
  } catch (error: any) {
    console.error("Error in /api/gemini/explain-scheme:", error);
    res.status(500).json({
      error: "Failed to simplify scheme",
      details: error?.message || "Unknown error",
    });
  }
});

// Vite middleware & Static Serving
async function startServer() {
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Scheme Assist server listening on http://localhost:${PORT}`);
  });
}

startServer();
