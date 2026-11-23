import { getUser, supabaseAdmin } from "../../../../lib/supabase";

export async function GET() {
  const user = await getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  const { count } = await supabaseAdmin.from("invoices").select("*", { count: "exact", head: true });
  const { data: emails } = await supabaseAdmin.from("invoices").select("customer_email");
  return Response.json({ invoices: count, customers: emails });
}
