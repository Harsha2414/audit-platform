import { db, stripe } from "../../../../lib/clients";

export async function GET(req: Request) {
  const url = new URL(req.url);
  const session = await stripe.checkout.sessions.retrieve(url.searchParams.get("session_id")!);
  await db.from("profiles").update({ plan: url.searchParams.get("plan") }).eq("id", session.metadata!.userId);
  return Response.redirect(`${process.env.APP_URL}/dashboard`);
}
