"use server";
import { supabaseAdmin } from "../../lib/supabase";

export async function deleteInvoice(id: string) {
  await supabaseAdmin.from("invoices").delete().eq("id", id);
}
