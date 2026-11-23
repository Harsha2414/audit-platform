// SAFE look-alike: same shape as invoices, but limits the row to its owner.
import { getUser, supabaseAdmin } from "../../../../lib/supabase";

export async function GET(_req: Request, { params }: { params: { id: string } }) {
  const user = await getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  const { data } = await supabaseAdmin.from("documents").select("*")
    .eq("id", params.id).eq("owner_id", user.id).single();
  if (!data) return new Response("Not found", { status: 404 });
  return Response.json(data);
}
