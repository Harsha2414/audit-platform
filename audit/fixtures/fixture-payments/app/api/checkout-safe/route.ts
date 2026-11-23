// SAFE look-alike: plan resolved on the server, quantity fixed, nothing grantable in metadata.
import { stripe, getUser, PLANS } from "../../../lib/clients";

export async function POST(req: Request) {
  const user = await getUser(req);
  if (!user) return new Response("Unauthorized", { status: 401 });
  const { plan } = await req.json();
  const p = PLANS[plan];
  if (!p) return new Response("Unknown plan", { status: 400 });
  const session = await stripe.checkout.sessions.create({
    mode: "subscription", client_reference_id: user.id,
    line_items: [{ price: p.priceId, quantity: 1 }],
    success_url: `${process.env.APP_URL}/dashboard`, cancel_url: `${process.env.APP_URL}/pricing`,
  });
  return Response.json({ url: session.url });
}
