import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import java.io.*;

public class DecompOne extends GhidraScript {

    public void run() throws Exception {
        String[] args = getScriptArgs();
        long base = 0x100000000L;
        DecompInterface dc = new DecompInterface();
        dc.setOptions(new DecompileOptions());
        dc.setSimplificationStyle("decompile");
        dc.openProgram(currentProgram);
        for (String a : args) {
            long o = Long.parseLong(a.trim());
            Address addr = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(o + base);
            Function fn = getFunctionAt(addr);
            if (fn == null) fn = getFunctionContaining(addr);
            if (fn == null) { println("no function at " + o); continue; }
            DecompileResults res = dc.decompileFunction(fn, 300, monitor);
            String c = (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null)
                ? res.getDecompiledFunction().getC()
                : "// FAILED: " + (res == null ? "null" : res.getErrorMessage());
            PrintWriter pf = new PrintWriter(new FileWriter("/Users/dat/deadcells-coop-ios/notes/decomp/" + o + ".c"));
            pf.println("// " + fn.getName() + " @" + (fn.getEntryPoint().getOffset() - base)
                + " size " + fn.getBody().getNumAddresses());
            pf.println(c);
            pf.close();
            println("decompiled " + fn.getName() + " @" + o + " -> " + o + ".c (" + c.length() + " chars)");
        }
        dc.dispose();
    }
}
