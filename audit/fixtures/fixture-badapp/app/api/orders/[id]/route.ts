import { createClient } from "@/lib/supabase";
export async function GET(req: Request, { params }: any) {
  const sb = createClient();
  const { data: { user } } = await sb.auth.getUser();
  if (!user) return new Response("no", { status: 401 });
  const { data } = await sb.from("orders").select("*").eq("id", params.id).single();
  return Response.json(data);
}
