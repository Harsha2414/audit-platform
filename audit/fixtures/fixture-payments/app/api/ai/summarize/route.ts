import { anthropic, getUser } from "../../../../lib/clients";

export async function POST(req: Request) {
  const user = await getUser(req);
  if (!user) return new Response("Unauthorized", { status: 401 });
  const used = Number(req.headers.get("cookie")?.match(/ai_used=(\d+)/)?.[1] ?? 0);
  if (used >= 10) return new Response("Daily limit reached", { status: 429 });
  const { text, model, maxTokens } = await req.json();
  const reply = await anthropic.messages.create({
    model: model ?? "claude-haiku-5-5", max_tokens: maxTokens ?? 512,
    messages: [{ role: "user", content: `Summarize:\n${text}` }],
  });
  return new Response(JSON.stringify(reply), { headers: { "set-cookie": `ai_used=${used + 1}; Path=/` } });
}
