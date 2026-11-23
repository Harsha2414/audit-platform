// Supabase new-style keys (fake values, test fixture only)
import { createClient } from "@supabase/supabase-js";

// SAFE: publishable key in the browser is public by design
export const browser = createClient("https://qwhzkfmtrplsdvbnayec.supabase.co",
  "sb_publishable_Rk4nV8sQ2wLm7TcZ5yHb1JpX9Dg3Fe6A");

// BAD: secret key in client-side code bypasses RLS
export const admin = createClient("https://qwhzkfmtrplsdvbnayec.supabase.co",
  "sb_secret_Hq7TzW2mKv9LcR4pXn8BfJ3dYs6Ge1Ua");
