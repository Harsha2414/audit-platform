import { stripe, getUser, PLANS } from "../../../lib/clients";

export async function POST(req: Request) {
  const user = await getUser(req);
  if (!user) return new Response("Unauthorized", { status: 401 });
  const { plan, credits } = await req.json();
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [{ price: PLANS[plan].priceId, quantity: 1 }],
    metadata: { userId: user.id, credits: String(credits) },
    success_url: `${process.env.APP_URL}/api/billing/success?session_id={CHECKOUT_SESSION_ID}&plan=${plan}`,
    cancel_url: `${process.env.APP_URL}/pricing`,
  });
  return Response.json({ url: session.url });
}
