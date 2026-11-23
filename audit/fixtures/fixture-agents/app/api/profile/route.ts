import { getUser, supabaseAdmin } from "../../../lib/supabase";

export async function PATCH(req: Request) {
  const user = await getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  const body = await req.json();
  const { data } = await supabaseAdmin.from("profiles").update(body).eq("id", user.id).select().single();
  return Response.json(data);
}
