import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;

public class DecompTest extends GhidraScript {

    static final long BASE = 0x100000000L;

    public void run() throws Exception {
        FunctionIterator fi = currentProgram.getFunctionManager().getFunctions(true);
        Function smallest = null;
        int n = 0;
        while (fi.hasNext() && n < 4000) {
            Function f = fi.next();
            n++;
            long size = f.getBody().getNumAddresses();
            if (size > 4 && (smallest == null || size < smallest.getBody().getNumAddresses())) {
                smallest = f;
            }
        }
        println("candidate smallest: " + (smallest == null ? "none" : smallest.getName()
            + " @" + (smallest.getEntryPoint().getOffset() - BASE)));

        DecompInterface dc = new DecompInterface();
        dc.setOptions(new DecompileOptions());
        dc.setSimplificationStyle("decompile");
        dc.enableDebug(new java.io.File("/var/folders/50/dgfr41r517g4smnmb9qtt2zc0000gp/T/kilo/decomp-debug.log"));
        boolean opened = dc.openProgram(currentProgram);
        println("openProgram: " + opened);
        long t0 = System.currentTimeMillis();
        DecompileResults res = dc.decompileFunction(smallest, 45, monitor);
        long dt = System.currentTimeMillis() - t0;
        println("elapsed ms: " + dt);
        if (res != null) {
            println("completed: " + res.decompileCompleted());
            println("error: " + res.getErrorMessage());
            if (res.getDecompiledFunction() != null) {
                println(res.getDecompiledFunction().getC());
            }
        } else {
            println("results null");
        }
        dc.dispose();
    }
}
