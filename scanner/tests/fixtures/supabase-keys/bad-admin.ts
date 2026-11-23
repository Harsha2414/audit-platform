// BAD: Supabase secret key shipped in client code (fake key, test fixture only)
import { createClient } from "@supabase/supabase-js";

export const admin = createClient(
  "https://qwhzkfmtrplsdvbnayec.supabase.co",
  "sb_secret_Hq7TzW2mKv9LcR4pXn8BfJ3dYs6Ge1Ua"
);
