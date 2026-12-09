import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class ExportRE extends GhidraScript {

    static final long BASE = 0x100000000L;

    long off(Address a) { return a.getOffset() - BASE; }

    String esc(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "").replace("\t", "\\t");
    }

    public void run() throws Exception {
        String outDir = "/Users/dat/deadcells-coop-ios/notes/";
        new File(outDir).mkdirs();

        // 1. function list
        PrintWriter funcs = new PrintWriter(new FileWriter(outDir + "ghidra-functions.csv"));
        funcs.println("offset,size,name");
        FunctionIterator fi = currentProgram.getFunctionManager().getFunctions(true);
        int nFuncs = 0;
        while (fi.hasNext()) {
            Function f = fi.next();
            long size = f.getBody().getNumAddresses();
            funcs.println(off(f.getEntryPoint()) + "," + size + "," + f.getName());
            nFuncs++;
        }
        funcs.close();
        println("functions: " + nFuncs);

        // 2. all defined strings with values
        Map<Address, String> strMap = new HashMap<>();
        PrintWriter strs = new PrintWriter(new FileWriter(outDir + "ghidra-strings.csv"));
        strs.println("offset,enc,value");
        DataIterator di = currentProgram.getListing().getDefinedData(true);
        int nStr = 0;
        while (di.hasNext()) {
            Data d = di.next();
            if (!d.hasStringValue()) continue;
            Object v = d.getValue();
            if (v == null) continue;
            String s = v.toString();
            if (s.isEmpty()) continue;
            String enc = d.getDataType().getName();
            String rec = off(d.getAddress()) + "," + enc + ",\"" + esc(s) + "\"";
            if (s.length() <= 400) strs.println(rec);
            strMap.put(d.getAddress(), s);
            nStr++;
        }
        strs.close();
        println("strings: " + nStr);

        // 3. refs to dotted class-name strings -> containing functions
        PrintWriter refs = new PrintWriter(new FileWriter(outDir + "class-xrefs.csv"));
        refs.println("string_offset,value,from_offset,func_offset,func_name,reftype");
        int nRefs = 0;
        List<Address> keys = new ArrayList<>(strMap.keySet());
        Collections.sort(keys);
        for (Address a : keys) {
            String s = strMap.get(a);
            if (s.indexOf('.') < 0 || s.length() > 120 || s.indexOf(' ') >= 0) continue;
            for (Reference r : getReferencesTo(a)) {
                Address from = r.getFromAddress();
                Function fn = getFunctionContaining(from);
                refs.println(off(a) + ",\"" + esc(s) + "\"," + off(from) + ","
                    + (fn == null ? "" : off(fn.getEntryPoint())) + ","
                    + (fn == null ? "" : fn.getName()) + "," + r.getReferenceType());
                nRefs++;
            }
        }
        refs.close();
        println("class xrefs: " + nRefs);

        // 4. decompiler smoke test: decompile the function referencing "level.Mob"
        Address mobStr = null;
        for (Address a : keys) {
            if ("level.Mob".equals(strMap.get(a))) { mobStr = a; break; }
        }
        if (mobStr != null) {
            Function target = null;
            for (Reference r : getReferencesTo(mobStr)) {
                Function fn = getFunctionContaining(r.getFromAddress());
                if (fn != null) { target = fn; break; }
            }
            if (target != null) {
                DecompInterface dc = new DecompInterface();
                dc.openProgram(currentProgram);
                DecompileResults res = dc.decompileFunction(target, 60, monitor);
                PrintWriter pf = new PrintWriter(new FileWriter(outDir + "decompile-proof.txt"));
                if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                    pf.println("// target function: " + target.getName() + " at offset " + off(target.getEntryPoint()));
                    pf.println(res.getDecompiledFunction().getC());
                    println("decompile OK for " + target.getName() + " @" + off(target.getEntryPoint()));
                } else {
                    pf.println("// decompile FAILED: " + (res == null ? "null" : res.getErrorMessage()));
                    println("decompile FAILED: " + (res == null ? "null" : res.getErrorMessage()));
                }
                pf.close();
                dc.dispose();
            } else {
                println("no function contains refs to level.Mob string");
            }
        } else {
            println("level.Mob string not found as defined data");
        }

        println("ExportRE done");
    }
}
