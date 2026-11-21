import Stripe from "stripe";
import { getServerSession } from "next-auth";
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
export async function POST(req: Request) {
  const session = await getServerSession();
  const body = await req.json();
  const s = await stripe.checkout.sessions.create({ line_items: [{ price_data: { currency: "usd", unit_amount: body.price, product_data: { name: "Pro" } }, quantity: 1 }], mode: "payment" });
  return Response.json({ url: s.url });
}
