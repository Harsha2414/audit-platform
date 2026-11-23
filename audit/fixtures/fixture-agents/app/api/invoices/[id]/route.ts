import { getUser, supabaseAdmin } from "../../../../lib/supabase";

export async function GET(_req: Request, { params }: { params: { id: string } }) {
  const user = await getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  const { data } = await supabaseAdmin.from("invoices").select("*").eq("id", params.id).single();
  return Response.json(data);
}
