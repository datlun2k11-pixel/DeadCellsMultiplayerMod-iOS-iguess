import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;

public class RefsTo2 extends GhidraScript {
    long off(Address a) { return a.getOffset() - 0x100000000L; }
    public void run() throws Exception {
        AddressSpace s = currentProgram.getAddressFactory().getDefaultAddressSpace();
        PrintWriter out = new PrintWriter(new FileWriter("/Users/dat/deadcells-coop-ios/notes/ondamagerefs.txt"));
        String[][] targets = { {"onDamage","21252934"}, {"onDie","21252982"}, {"lastReceivedAtkSource","21562650"} };
        for (String[] t : targets) {
            out.println("### \"" + t[0] + "\" @" + t[1]);
            Address strAddr = s.getAddress(Long.parseLong(t[1]) + 0x100000000L);
            for (Reference r : getReferencesTo(strAddr)) {
                Address from = r.getFromAddress();
                Function fn = getFunctionContaining(from);
                out.println("  " + r.getReferenceType() + " from " + off(from)
                    + " in " + (fn == null ? "?" : fn.getName() + " @" + off(fn.getEntryPoint())));
            }
            out.println();
        }
        out.close();
        println("RefsTo2 done");
    }
}
