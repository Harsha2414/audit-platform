// SAFE look-alike: admin route that checks the role stored server-side.
import { getUser, supabaseAdmin } from "../../../../lib/supabase";

export async function GET() {
  const user = await getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  const { data: me } = await supabaseAdmin.from("profiles").select("role").eq("id", user.id).single();
  if (me?.role !== "admin") return new Response("Forbidden", { status: 403 });
  const { data } = await supabaseAdmin.from("profiles").select("id, full_name, role");
  return Response.json(data);
}
