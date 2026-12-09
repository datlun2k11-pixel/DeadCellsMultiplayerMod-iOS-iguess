import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.*;
import ghidra.program.model.lang.Register;
import java.io.*;
import java.util.*;

public class TrackInit extends GhidraScript {

    static final long BASE = 0x100000000L;

    long off(Address a) { return a.getOffset() - BASE; }

    String regKey(Register r) {
        String n = r.getName();
        return n.startsWith("w") ? "x" + n.substring(1) : n;
    }

    public void run() throws Exception {
        String[] fns = { "FUN_10106dfa8", "FUN_10101c814" };
        FunctionIterator fi = currentProgram.getFunctionManager().getFunctions(true);
        Map<String, Function> byName = new HashMap<String, Function>();
        while (fi.hasNext()) { Function f = fi.next(); byName.put(f.getName(), f); }

        TreeMap<Long, Long> mem = new TreeMap<Long, Long>();
        for (String fname : fns) {
            Function f = byName.get(fname);
            if (f == null) { println("missing " + fname); continue; }
            HashMap<String, Long> regs = new HashMap<String, Long>();
            InstructionIterator ii = currentProgram.getListing().getInstructions(f.getBody(), true);
            int n = 0;
            while (ii.hasNext()) {
                Instruction ins = ii.next();
                n++;
                String mnem = ins.getMnemonicString();
                java.util.List<Object> flat = new java.util.ArrayList<Object>();
                for (int i = 0; i < ins.getNumOperands(); i++)
                    for (Object o : ins.getOpObjects(i)) flat.add(o);
                Object[] ops = flat.toArray();

                String destKey = (ops.length > 0 && ops[0] instanceof Register
                    && !((Register) ops[0]).getName().equals("xzr")) ? regKey((Register) ops[0]) : null;

                if (mnem.equals("adrp") && ops.length >= 2 && ops[0] instanceof Register
                    && (ops[1] instanceof Address || ops[1] instanceof Scalar)) {
                    long page = (ops[1] instanceof Address) ? ((Address) ops[1]).getOffset() : ((Scalar) ops[1]).getValue();
                    if (destKey != null) regs.remove(destKey);
                    regs.put(destKey, Long.valueOf(page));
                } else if (mnem.equals("add")
                    && ops.length >= 3 && ops[0] instanceof Register && ops[1] instanceof Register && ops[2] instanceof Scalar) {
                    Long base = regs.get(regKey((Register) ops[1]));
                    if (destKey != null) regs.remove(destKey);
                    if (base != null) regs.put(regKey((Register) ops[0]), Long.valueOf(base.longValue() + ((Scalar) ops[2]).getValue()));
                } else if (mnem.equals("mov") && ops.length >= 2 && ops[0] instanceof Register && ops[1] instanceof Register) {
                    Long v = regs.get(regKey((Register) ops[1]));
                    if (destKey != null) regs.remove(destKey);
                    if (v != null) regs.put(regKey((Register) ops[0]), v);
                } else if ((mnem.equals("str") || mnem.equals("stur")) && ops.length >= 2) {
                    Long val = null;
                    if (ops[0] instanceof Register) val = regs.get(regKey((Register) ops[0]));
                    Address dst = null;
                    for (int i = 1; i < ops.length; i++) {
                        if (ops[i] instanceof Address) { dst = (Address) ops[i]; break; }
                    }
                    if (dst == null) {
                        Long b = null; long d = 0;
                        for (int i = 1; i < ops.length; i++) {
                            if (ops[i] instanceof Register) {
                                Long bb = regs.get(regKey((Register) ops[i]));
                                if (bb != null) b = bb;
                            } else if (ops[i] instanceof Scalar) {
                                d = ((Scalar) ops[i]).getValue();
                            }
                        }
                        if (b != null) dst = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(b.longValue() + d);
                    }
                    if (dst != null && val != null) mem.put(Long.valueOf(off(dst)), Long.valueOf(val.longValue()));
                } else {
                    if (destKey != null) regs.remove(destKey);
                }
            }
            println(fname + ": " + n + " instructions, stores " + mem.size());
        }

        PrintWriter out = new PrintWriter(new FileWriter("/Users/dat/deadcells-coop-ios/notes/initmem.txt"));
        FunctionManager fm = currentProgram.getFunctionManager();
        for (Map.Entry<Long, Long> e : mem.entrySet()) {
            long v = e.getValue().longValue();
            Function tf = fm.getFunctionAt(currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(v));
            out.println(e.getKey() + " -> " + v + (tf != null ? " " + tf.getName() : ""));
        }
        out.close();
        println("TrackInit done: " + mem.size() + " tracked stores");
    }
}
