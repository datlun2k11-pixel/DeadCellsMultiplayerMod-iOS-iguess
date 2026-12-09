import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;

public class OpDebug extends GhidraScript {
    public void run() throws Exception {
        AddressSpace s = currentProgram.getAddressFactory().getDefaultAddressSpace();
        long[] sites = { 17249348L, 17249352L, 17249336L, 17249340L, 17249344L };
        for (long site : sites) {
            Instruction ins = currentProgram.getListing().getInstructionAt(s.getAddress(site + 0x100000000L));
            if (ins == null) { println("no ins at " + site); continue; }
            StringBuilder sb = new StringBuilder(ins + " | ops:");
            for (int i = 0; i < ins.getNumOperands(); i++) {
                for (Object o : ins.getOpObjects(i)) {
                    sb.append(" [" + i + "] " + o.getClass().getSimpleName() + "=" + o);
                }
            }
            println(sb.toString());
        }
    }
}
