// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Exact-schedule calls out of a function in a tests/fixtures/opaque-calls.py image.
// Run as preScript with "prepare", then as postScript with no arguments.

import c6000.C6000PacketContext;
import c6000.C6000PipelineContracts;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.symbol.SourceType;
import java.util.List;
import java.util.Set;

public class C6000OpaqueCallsTest extends GhidraScript {
	private static final long[] ENTRIES = { 0x1000L, 0x1040L, 0x1080L, 0x10c0L, 0x1100L, 0x1140L, 0x1180L, 0x11c0L, 0x1200L, 0x1240L, 0x1280L, 0x12c0L, 0x1300L, 0x1340L, 0x1380L };
	private static final String[] NAMES = { "leaf", "dcall", "rcall", "copylink", "predlink", "loadcall", "nolink", "tcall", "rtwo", "rdyn", "twoarg", "pair", "ldarg", "mparg", "predarg" };
	private int checks;
	private final List<String> failed = new java.util.ArrayList<>();

	interface Action { void run() throws Exception; }

	@Override
	protected void run() throws Exception {
		if (getScriptArgs().length == 1 && getScriptArgs()[0].equals("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(0x1040L));
			C6000PacketContext.prime(currentProgram, monitor);
			for (int i = 0; i < ENTRIES.length; i++) {
				disassemble(toAddr(ENTRIES[i]));
				createFunction(toAddr(ENTRIES[i]), NAMES[i]);
			}
			// int leaf(int), as a header would declare it
			var x = new ParameterImpl("x", IntegerDataType.dataType, currentProgram);
			function("leaf").updateFunction(null, new ReturnParameterImpl(IntegerDataType.dataType, currentProgram),
				List.of(x), Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED);
			return;
		}
		// Known-good: the link is proven, nothing is in flight at the landing; the callee is CALLed.
		check("dcall", () -> expect("dcall", "leaf(5)"));
		check("copylink", () -> expect("copylink", "leaf(3)"));
		check("predlink", () -> expect("predlink", "leaf(7)"));
		// B3 still holds this function's return address: CALL, then return.
		check("tcall", () -> expect("tcall", "leaf(4)"));
		// The pointer's call is a CALLIND on B4 as read when the branch issued.
		check("rcall", () -> expect("rcall", "(*param_2)(9)"));
		// Pointers known at E1 are direct calls: the decompiler keys a resolved CALLIND by
		// instruction address, which all of a schedule's ops share, so two would get one callee.
		check("rtwo", () -> expect("rtwo", "leaf(9)", "dcall()"));
		check("rdyn", () -> refuses("rdyn", "a second call through an unknown pointer"));
		// An argument written after an earlier call: an always-true write guard would merge in the
		// value from before that call, and parameter recovery would drop the argument. twoarg's
		// MVK exercises the predicate guard, ldarg's LDW the raw-write guard, mparg's MPY an E2 write.
		check("twoarg", () -> expect("twoarg", "iVar1 = leaf(5);", "pair(iVar1,7);"));
		check("ldarg", () -> expect("ldarg", "iVar1 = leaf(5);", "pair(iVar1,in_stack_00000000);"));
		check("mparg", () -> expect("mparg", "iVar1 = leaf(5);", "pair(iVar1,0x31);"));
		// [B0] MVK 7,B4 after MVK 1,B0: a predicate the path knows is true is no guard either.
		check("predarg", () -> expect("predarg", "iVar1 = leaf(5);", "pair(iVar1,7);"));
		// Known-bad: a load still in flight would land in the callee's cycles.
		check("loadcall", () -> refuses("loadcall", "effects in flight at the call"));
		// Known-bad: B3 holds a return point of this function only when A1 is nonzero. The call
		// analyzer marks the jump a tail call, which the schedule must not take as a proof.
		check("nolink", () -> {
			var jump = getInstructionAt(toAddr(0x1188L));
			if (jump == null || jump.getFlowOverride() != FlowOverride.CALL_RETURN) {
				throw new AssertionError("fixture shape changed: nolink jump " + jump);
			}
			refuses("nolink", "no exact return link in B3");
		});
		if (!failed.isEmpty()) throw new AssertionError("failed: " + failed);
		println("C6000_OPAQUE_CALLS_OK checks=" + checks);
	}

	// Every case runs, so a failure names each case it affects.
	private void check(String name, Action action) {
		try {
			action.run();
			println("C6000_OPAQUE_CASE " + name + " PASS");
		}
		catch (Throwable error) {
			println("C6000_OPAQUE_CASE " + name + " FAIL " + error);
			failed.add(name);
		}
	}

	private Function function(String name) {
		for (int i = 0; i < NAMES.length; i++) if (NAMES[i].equals(name)) return getFunctionAt(toAddr(ENTRIES[i]));
		throw new AssertionError(name);
	}

	private void expect(String name, String... calls) throws Exception {
		Function f = function(name);
		var review = review(f);
		C6000PipelineContracts.record(currentProgram, f, review, monitor);
		C6000PipelineContracts.activate(currentProgram, f, monitor);
		String c = decompile(f);
		for (String call : calls) if (!c.contains(call)) throw new AssertionError(name + " must show " + call + ":\n" + c);
		if (c.contains("while( true )") || c.contains("while (true)")) throw new AssertionError(name + " has a spurious loop:\n" + c);
		println("C6000_OPAQUE_CALL " + name + "\n" + c);
		checks++;
	}

	private C6000PipelineContracts.Review review(Function f) throws Exception {
		long start = f.getEntryPoint().getOffset() & ~31L;
		byte[] bytes = getBytes(toAddr(start), 32);
		var source = new C6000PipelineContracts.SourceWindow(start, 32, C6000PipelineContracts.sha256(bytes));
		return C6000PipelineContracts.review(currentProgram, f, "fixture entry: drained pipeline", Set.of(),
			List.of(source), monitor);
	}

	private void refuses(String name, String reason) throws Exception {
		Action action = () -> review(function(name));
		try {
			action.run();
		}
		catch (Exception error) {
			if (!error.toString().contains(reason)) throw new AssertionError("wrong refusal: " + error, error);
			checks++;
			return;
		}
		throw new AssertionError(name + " accepted: " + reason);
	}

	private String decompile(Function f) {
		var decompiler = new DecompInterface();
		try {
			decompiler.openProgram(currentProgram);
			var result = decompiler.decompileFunction(f, 60, monitor);
			if (result == null || result.getDecompiledFunction() == null) {
				throw new AssertionError("decompile failed: " + (result == null ? "null" : result.getErrorMessage()));
			}
			return result.getDecompiledFunction().getC();
		}
		finally {
			decompiler.dispose();
		}
	}
}
