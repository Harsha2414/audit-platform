import { createClient } from "@supabase/supabase-js";
import { cookies } from "next/headers";
import { createServerClient } from "@supabase/ssr";

// Admin client: bypasses Row Level Security. Server only.
export const supabaseAdmin = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);

export function supabaseServer() {
  const store = cookies();
  return createServerClient(process.env.SUPABASE_URL!, process.env.SUPABASE_ANON_KEY!, {
    cookies: { get: (n: string) => store.get(n)?.value },
  });
}

export async function getUser() {
  const { data } = await supabaseServer().auth.getUser();
  return data.user;
}
