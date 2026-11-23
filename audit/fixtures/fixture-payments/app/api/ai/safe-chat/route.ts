// SAFE look-alike: signed-in user, limit keyed by the verified user id, fixed model and token cap, input capped.
import { anthropic, getUser, limiter } from "../../../../lib/clients";

export async function POST(req: Request) {
  const user = await getUser(req);
  if (!user) return new Response("Unauthorized", { status: 401 });
  const { success } = await limiter.limit(`chat:${user.id}`);
  if (!success) return new Response("Too many requests", { status: 429 });
  const { question } = await req.json();
  const text = String(question).slice(0, 2000);
  const reply = await anthropic.messages.create({ model: "claude-haiku-5-5", max_tokens: 512,
    messages: [{ role: "user", content: text }] });
  return Response.json(reply);
}
