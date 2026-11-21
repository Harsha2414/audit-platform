import { createClient } from "@supabase/supabase-js";
export async function GET() {
  const sb = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
  const { data } = await sb.from("profiles").select("*");
  return Response.json(data);
}
