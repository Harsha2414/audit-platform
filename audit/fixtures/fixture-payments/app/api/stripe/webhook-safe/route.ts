// SAFE look-alike: verified signature, credits looked up from the purchased price, idempotent by event id.
import { stripe, db, PLANS } from "../../../../lib/clients";

export async function POST(req: Request) {
  const sig = req.headers.get("stripe-signature")!;
  const event = stripe.webhooks.constructEvent(await req.text(), sig, process.env.STRIPE_WEBHOOK_SECRET!);
  const { error } = await db.from("stripe_events").insert({ id: event.id });
  if (error) return new Response("already handled");
  if (event.type === "checkout.session.completed") {
    const s = event.data.object as any;
    const items = await stripe.checkout.sessions.listLineItems(s.id);
    const plan = Object.values(PLANS).find((p) => p.priceId === items.data[0]?.price?.id);
    if (plan && s.payment_status === "paid")
      await db.rpc("add_credits", { uid: s.client_reference_id, amount: plan.credits });
  }
  return new Response("ok");
}
