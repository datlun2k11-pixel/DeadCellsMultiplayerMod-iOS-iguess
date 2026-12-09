import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class ScanInits extends GhidraScript {

    static final long BASE = 0x100000000L;
    static final long[][] TABLES = {
        { 24429496L, 24183768L },   // en.Hero: x0 entry, x1 table
        { 24472440L, 24219352L },   // level.Mob
        { 24472408L, 24219320L },   // level.MobPlatform (nearby entries)
    };

    long off(Address a) { return a.getOffset() - BASE; }

    public void run() throws Exception {
        AddressSpace s = currentProgram.getAddressFactory().getDefaultAddressSpace();
        DecompInterface dc = new DecompInterface();
        dc.setOptions(new DecompileOptions());
        dc.setSimplificationStyle("decompile");
        dc.openProgram(currentProgram);

        Set<Function> inits = new LinkedHashSet<Function>();
        PrintWriter out = new PrintWriter(new FileWriter("/Users/dat/deadcells-coop-ios/notes/initfuncs.txt"));
        for (long[] t : TABLES) {
            for (long entry : t) {
                for (long delta = 0; delta <= 0x40; delta += 8) {
                    Address a = s.getAddress(entry + BASE + delta);
                    for (Reference r : getReferencesTo(a)) {
                        Function fn = getFunctionContaining(r.getFromAddress());
                        if (fn != null) {
                            out.println("table " + entry + "+" + delta + " <- ref from " + off(r.getFromAddress())
                                + " in " + fn.getName() + " @" + off(fn.getEntryPoint()));
                            inits.add(fn);
                        }
                    }
                }
            }
        }
        out.println("init functions: " + inits.size());
        for (Function fn : inits) {
            long o = off(fn.getEntryPoint());
            DecompileResults res = dc.decompileFunction(fn, 300, monitor);
            String c = (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null)
                ? res.getDecompiledFunction().getC() : "// FAILED: " + res.getErrorMessage();
            PrintWriter pf = new PrintWriter(new FileWriter("/Users/dat/deadcells-coop-ios/notes/decomp/init_" + o + ".c"));
            pf.println("// init fn @" + o + " size " + fn.getBody().getNumAddresses());
            pf.println(c);
            pf.close();
            out.println("decompiled init_" + o + ".c (" + c.length() + " chars)");
        }
        out.close();
        dc.dispose();
        println("ScanInits done: " + inits.size() + " init functions");
    }
}
