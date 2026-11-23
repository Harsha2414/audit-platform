import Stripe from "stripe";
export async function POST(req: Request) {
  const event = await req.json();
  if (event.type === "checkout.session.completed") { /* mark paid */ }
  return Response.json({ ok: true });
}
