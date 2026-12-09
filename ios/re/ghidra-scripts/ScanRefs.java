import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class ScanRefs extends GhidraScript {

    static final long BASE = 0x100000000L;
    static final String[] TARGETS = {
        "en.Hero", "level.Mob", "tool.Weapon", "tool.WeaponSkill",
        "level.LevelGen", "tool.HeroManager", "level.MobPlatform"
    };

    long off(Address a) { return a.getOffset() - BASE; }

    public void run() throws Exception {
        PrintWriter out = new PrintWriter(new FileWriter("/Users/dat/deadcells-coop-ios/notes/scanrefs.txt"));
        AddressSpace s = currentProgram.getAddressFactory().getDefaultAddressSpace();

        for (String name : TARGETS) {
            Address strAddr = null;
            DataIterator di = currentProgram.getListing().getDefinedData(true);
            while (di.hasNext()) {
                Data d = di.next();
                if (d.hasStringValue() && name.equals(d.getValue())) { strAddr = d.getAddress(); break; }
            }
            if (strAddr == null) { out.println("### " + name + ": no string"); continue; }
            out.println("### " + name + " string@" + off(strAddr));

            ReferenceIterator ri = currentProgram.getReferenceManager().getReferencesTo(strAddr);
            while (ri.hasNext()) {
                Reference r = ri.next();
                Address from = r.getFromAddress();
                Function fn = getFunctionContaining(from);
                if (fn == null) { out.println("  ref " + r.getReferenceType() + " from " + off(from) + " (no func)"); continue; }
                out.println("  ref " + r.getReferenceType() + " from " + off(from) + " in " + fn.getName());
                if (!r.getReferenceType().isCall() && !fn.getName().startsWith("FUN_10101c814")) continue;

                // scan instruction window around the site
                Address lo = from.subtract(0x180);
                InstructionIterator ii = currentProgram.getListing().getInstructions(lo, true);
                List<String> lines = new ArrayList<String>();
                int count = 0;
                Address cur = lo;
                while (count < 130 && cur != null && cur.subtract(from) < 0x30) {
                    Instruction ins = currentProgram.getListing().getInstructionAt(cur);
                    if (ins == null) { cur = cur.add(4); continue; }
                    for (Reference rf : ins.getReferencesFrom()) {
                        long t = off(rf.getToAddress());
                        String label = "";
                        Function tf = getFunctionAt(rf.getToAddress());
                        if (tf != null) label = tf.getName();
                        lines.add("    @" + off(ins.getAddress()) + " " + ins + "  -> " + t + " " + label);
                    }
                    cur = ins.getMaxAddress().add(1);
                    count++;
                }
                for (String l : lines) out.println(l);
            }
            out.println();
        }
        out.close();
        println("ScanRefs done");
    }
}
