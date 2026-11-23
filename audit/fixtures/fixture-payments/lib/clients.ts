import Stripe from "stripe";
import Anthropic from "@anthropic-ai/sdk";
import { createClient } from "@supabase/supabase-js";
import { Ratelimit } from "@upstash/ratelimit";
import { Redis } from "@upstash/redis";

export const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
export const anthropic = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY! });
export const db = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
export const limiter = new Ratelimit({ redis: Redis.fromEnv(), limiter: Ratelimit.slidingWindow(20, "1 d") });

export const PLANS: Record<string, { priceId: string; credits: number }> = {
  starter: { priceId: "price_starter_monthly", credits: 100 },
  pro: { priceId: "price_pro_monthly", credits: 1000 },
};

export async function getUser(req: Request) {
  const token = req.headers.get("authorization")?.replace("Bearer ", "");
  if (!token) return null;
  const { data } = await db.auth.getUser(token);
  return data.user;
}
