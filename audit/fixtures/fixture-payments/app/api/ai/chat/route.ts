import { anthropic, limiter } from "../../../../lib/clients";

export async function POST(req: Request) {
  const who = req.headers.get("x-user-id") ?? "anonymous";
  const { success } = await limiter.limit(who);
  if (!success) return new Response("Too many requests", { status: 429 });
  const { messages } = await req.json();
  const reply = await anthropic.messages.create({ model: "claude-haiku-5-5", max_tokens: 1024, messages });
  return Response.json(reply);
}
