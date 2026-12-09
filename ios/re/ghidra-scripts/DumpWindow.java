import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;

public class DumpWindow extends GhidraScript {

    static final long BASE = 0x100000000L;

    long off(Address a) { return a.getOffset() - BASE; }

    public void run() throws Exception {
        String[] args = getScriptArgs();
        AddressSpace s = currentProgram.getAddressFactory().getDefaultAddressSpace();
        PrintWriter out = new PrintWriter(new FileWriter("/Users/dat/deadcells-coop-ios/notes/windows.txt"));
        for (String a : args) {
            long site = Long.parseLong(a.trim());
            out.println("=== site " + site + " ===");
            Address cur = s.getAddress(site - 0x50 + BASE);
            for (int i = 0; i < 40; i++) {
                Instruction ins = currentProgram.getListing().getInstructionAt(cur);
                if (ins != null) {
                    StringBuilder sb = new StringBuilder("  @" + off(ins.getAddress()) + " " + ins);
                    for (Reference r : ins.getReferencesFrom()) {
                        long t = off(r.getToAddress());
                        Function tf = getFunctionAt(r.getToAddress());
                        Data td = currentProgram.getListing().getDataAt(r.getToAddress());
                        String lbl = tf != null ? tf.getName()
                            : (td != null && td.hasStringValue() ? "\"" + td.getValue() + "\"" : "");
                        sb.append("  ->" + t + (lbl.isEmpty() ? "" : " " + lbl));
                    }
                    out.println(sb);
                    cur = ins.getMaxAddress().add(1);
                } else {
                    cur = cur.add(4);
                }
                if (off(cur) > site + 0x20) break;
            }
            out.println();
        }
        out.close();
        println("DumpWindow done");
    }
}
