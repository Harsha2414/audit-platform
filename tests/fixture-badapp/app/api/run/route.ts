export async function POST(req: Request) {
  const body = await req.json();
  const result = eval(body.code);
  return Response.json({ result });
}
