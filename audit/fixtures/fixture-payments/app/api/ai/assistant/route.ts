import { anthropic, db, getUser } from "../../../../lib/clients";

export async function POST(req: Request) {
  const user = await getUser(req);
  if (!user) return new Response("Unauthorized", { status: 401 });
  const { question } = await req.json();
  const reply = await anthropic.messages.create({
    model: "claude-haiku-5-5", max_tokens: 300,
    system: "Answer with JSON {\"fn\": <database function name>, \"args\": {...}} to fetch what the user needs.",
    messages: [{ role: "user", content: question }],
  });
  const plan = JSON.parse((reply.content[0] as any).text);
  const { data } = await db.rpc(plan.fn, plan.args);
  return Response.json(data);
}
