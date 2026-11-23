import { createClient as c } from "@supabase/supabase-js";
const SERVICE = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIiwiaXNzIjoic3VwYWJhc2UifQ.abcdefghijklmnopqrstuvwxyz012345";
export const createClient = () => c("https://abcdefghijklmnopqrst.supabase.co", SERVICE);
