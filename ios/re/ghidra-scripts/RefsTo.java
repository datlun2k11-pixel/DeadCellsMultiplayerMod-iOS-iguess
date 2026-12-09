import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class RefsTo extends GhidraScript {

    static final long BASE = 0x100000000L;
    static final String[][] TARGETS = {
        { "kill", "21252634" }, { "fixedUpdate", "21255660" }, { "revive", "21315552" },
        { "damage", "21330480" }, { "respawn", "21453806" }, { "generate", "21493258" },
        { "onDie", "21252982" }, { "onHit", "21272280" }, { "spawn", "21543884" },
        { "update", "21219060" }
    };

    long off(Address a) { return a.getOffset() - BASE; }

    public void run() throws Exception {
        AddressSpace s = currentProgram.getAddressFactory().getDefaultAddressSpace();
        DecompInterface dc = new DecompInterface();
        dc.setOptions(new DecompileOptions());
        dc.setSimplificationStyle("decompile");
        dc.openProgram(currentProgram);

        PrintWriter out = new PrintWriter(new FileWriter("/Users/dat/deadcells-coop-ios/notes/methodrefs.txt"));
        for (String[] t : TARGETS) {
            Address strAddr = s.getAddress(Long.parseLong(t[1]) + BASE);
            out.println("### \"" + t[0] + "\" @" + t[1]);
            for (Reference r : getReferencesTo(strAddr)) {
                Address from = r.getFromAddress();
                Function fn = getFunctionContaining(from);
                out.println("  " + r.getReferenceType() + " from " + off(from)
                    + " in " + (fn == null ? "?" : fn.getName() + " @" + off(fn.getEntryPoint())));
            }
            out.println();
        }
        out.close();
        dc.dispose();
        println("RefsTo done");
    }
}
