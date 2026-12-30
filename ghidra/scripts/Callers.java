import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.Address;
import java.io.PrintWriter;
import java.util.*;

public class Callers extends GhidraScript {
    public void run() throws Exception {
        long[] targets = {0x40af10L, 0x40af68L, 0x401ca0L, 0x401d00L, 0x401e50L, 0x40bf98L, 0x40d040L, 0x40d4fcL};
        Set<Long> tset = new HashSet<>();
        for (long t : targets) tset.add(t);
        String outDir = System.getenv("TEARDOWN_OUT");
        if (outDir == null) outDir = ".";
        String outPath = outDir + "/tmpServer_callers.txt";
        PrintWriter out = new PrintWriter(outPath);
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        FunctionManager fm = currentProgram.getFunctionManager();
        Listing lst = currentProgram.getListing();
        for (Function f : fm.getFunctions(true)) {
            Set<String> calls = new TreeSet<>();
            InstructionIterator ii = lst.getInstructions(f.getBody(), true);
            while (ii.hasNext()) {
                Instruction ins = ii.next();
                for (Reference r : ins.getReferencesFrom()) {
                    if (r.getReferenceType().isCall() || r.getReferenceType().isJump()) {
                        long off = r.getToAddress().getOffset();
                        if (tset.contains(off)) calls.add(String.format("0x%08x", off));
                    }
                }
            }
            if (!calls.isEmpty()) {
                out.println("CALLER " + f.getName() + " @ 0x" + Long.toHexString(f.getEntryPoint().getOffset()) + " calls " + calls);
                DecompileResults res = ifc.decompileFunction(f, 90, monitor);
                if (res != null && res.decompileCompleted()) {
                    out.println(res.getDecompiledFunction().getC());
                }
                out.flush();
            }
        }
        out.close();
        println("Callers done");
    }
}
