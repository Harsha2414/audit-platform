import { stripe, db } from "../../../../lib/clients";

export async function POST(req: Request) {
  const sig = req.headers.get("stripe-signature")!;
  const event = stripe.webhooks.constructEvent(await req.text(), sig, process.env.STRIPE_WEBHOOK_SECRET!);
  if (event.type === "checkout.session.completed") {
    const s = event.data.object as any;
    await db.rpc("add_credits", { uid: s.metadata.userId, amount: Number(s.metadata.credits) });
  }
  return new Response("ok");
}
