// SAFE: publishable key in the browser is public by design (fake key, test fixture only)
import { createClient } from "@supabase/supabase-js";

export const supabase = createClient(
  "https://qwhzkfmtrplsdvbnayec.supabase.co",
  "sb_publishable_Rk4nV8sQ2wLm7TcZ5yHb1JpX9Dg3Fe6A"
);

// Placeholder from docs: must NOT be reported
const SERVER_KEY_DOCS = "sb_secret_your-secret-key-goes-here-xxxxxx";
