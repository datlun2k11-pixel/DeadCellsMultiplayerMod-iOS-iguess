import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class DumpClass extends GhidraScript {

    static final long BASE = 0x100000000L;
    static final String[] TARGETS = {
        "en.Hero", "level.Mob", "tool.Weapon", "tool.WeaponSkill",
        "level.LevelGen", "level.Level", "boot.Boot", "tool.HeroManager",
        "en.MobDead", "level.MobPlatform"
    };

    Memory mem;
    DecompInterface dc;

    long off(Address a) { return a.getOffset() - BASE; }

    boolean inText(long v) {
        return v >= 0x100000000L && v < 0x102000000L;
    }

    String esc(String s) {
        return s == null ? "" : s.replace("\n", " ").replace("\"", "");
    }

    void dumpClass(String name, PrintWriter out) throws Exception {
        Address strAddr = null;
        DataIterator di = currentProgram.getListing().getDefinedData(true);
        while (di.hasNext()) {
            Data d = di.next();
            if (d.hasStringValue() && name.equals(d.getValue())) { strAddr = d.getAddress(); break; }
        }
        if (strAddr == null) { out.println("### " + name + ": string not found"); return; }

        out.println("### " + name + " string@" + off(strAddr));
        ReferenceIterator ri = currentProgram.getReferenceManager().getReferencesTo(strAddr);
        Set<Long> funcs = new TreeSet<Long>();
        List<long[]> sites = new ArrayList<long[]>();
        while (ri.hasNext()) {
            Reference r = ri.next();
            Address from = r.getFromAddress();
            if (r.getReferenceType().isData()) {
                sites.add(new long[]{ off(from), 0 });
                long start = off(from) - 0x200;
                if (start < 0) start = 0;
                for (long a = start; a < off(from) + 0x400; a += 8) {
                    try {
                        long v = mem.getLong(currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(a + BASE));
                        if (inText(v)) {
                            Function fn = getFunctionContaining(currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(v));
                            if (fn != null) funcs.add(off(fn.getEntryPoint()));
                        }
                    } catch (Exception e) { break; }
                }
            } else {
                Function fn = getFunctionContaining(from);
                sites.add(new long[]{ off(from), fn == null ? 0 : off(fn.getEntryPoint()) });
            }
        }
        out.println("sites: " + sites.size() + " data-window member funcs: " + funcs.size());
        for (long[] s : sites) out.println("  ref from " + s[0] + (s[1] != 0 ? " func " + s[1] : ""));
        List<Long> fl = new ArrayList<Long>(funcs);
        for (int i = 0; i < fl.size() && i < 40; i++) out.println("  memberfn " + fl.get(i));
        out.println();

        // decompile up to 6 member functions per class
        File dir = new File("/Users/dat/deadcells-coop-ios/notes/decomp/" + name.replace('.', '_'));
        dir.mkdirs();
        int done = 0;
        for (long f : fl) {
            if (done >= 6) break;
            Function fn = getFunctionAt(currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(f + BASE));
            if (fn == null) continue;
            DecompileResults res = dc.decompileFunction(fn, 120, monitor);
            if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                PrintWriter pf = new PrintWriter(new FileWriter(new File(dir, f + ".c")));
                pf.println("// " + name + " member @" + f + " size " + fn.getBody().getNumAddresses());
                pf.println(res.getDecompiledFunction().getC());
                pf.close();
                done++;
            }
        }
        out.println("decompiled " + done + " into " + dir);
        out.println();
    }

    public void run() throws Exception {
        mem = currentProgram.getMemory();
        dc = new DecompInterface();
        dc.setOptions(new DecompileOptions());
        dc.setSimplificationStyle("decompile");
        dc.openProgram(currentProgram);

        PrintWriter out = new PrintWriter(new FileWriter("/Users/dat/deadcells-coop-ios/notes/classfuncs.txt"));
        for (String t : TARGETS) {
            try { dumpClass(t, out); } catch (Exception e) { out.println("### " + t + " ERROR: " + e); }
        }
        out.close();
        dc.dispose();
        println("DumpClass done");
    }
}
