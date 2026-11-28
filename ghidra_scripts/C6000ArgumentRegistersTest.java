// SPDX-License-Identifier: Apache-2.0
// @category C6000
// C6000 Argument Registers on a tests/fixtures/argument-registers.py image.
// Run as preScript with "prepare", then as postScript with no arguments.

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.symbol.SourceType;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

public class C6000ArgumentRegistersTest extends GhidraScript {
	private static final long[] ENTRIES = { 0x1000L, 0x1040L, 0x1080L, 0x10c0L, 0x1100L, 0x1140L, 0x1180L, 0x11c0L };
	private static final String[] NAMES = { "slot", "fwd", "same", "late", "saver", "pairarg", "typed", "opaque" };
	private final List<String> failed = new ArrayList<>();
	private int checks;

	@Override
	protected void run() throws Exception {
		if (getScriptArgs().length == 1 && getScriptArgs()[0].equals("prepare")) {
			c6000.C6000PacketContext.prime(currentProgram, monitor);
			for (int i = 0; i < ENTRIES.length; i++) {
				disassemble(toAddr(ENTRIES[i]));
				createFunction(toAddr(ENTRIES[i]), NAMES[i]);
			}
			// void typed(void), as a header would declare it
			function("typed").updateFunction(null, null, List.of(), Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
				true, SourceType.USER_DEFINED);
			return;
		}
		// Reads in delay slots, a callee's reads through a tail call, a same-packet read of the
		// old value, a read in a load's delay slots, and a pair.
		expect("slot", SourceType.ANALYSIS, "A4:4 B4:4");
		expect("fwd", SourceType.ANALYSIS, "A4:4 B4:4");
		expect("same", SourceType.ANALYSIS, "A4:4");
		expect("late", SourceType.ANALYSIS, "A4:4 B4:4 A6:4");
		// A register saved and restored is read, but its value is never used.
		expect("saver", SourceType.ANALYSIS, "A4:4");
		expect("pairarg", SourceType.ANALYSIS, "A5_A4:8");
		// Left alone: a hand-written prototype, and code the analysis cannot follow.
		expect("typed", SourceType.USER_DEFINED, "");
		expect("opaque", SourceType.DEFAULT, null);
		// A second run finds its own signatures current and changes nothing.
		int again = c6000.C6000ArgumentAnalyzer.apply(currentProgram, monitor);
		println("C6000_ARGUMENT_CASE rerun " + (again == 0 ? "PASS" : "FAIL " + again));
		if (again == 0) checks++;
		else failed.add("rerun");
		if (!failed.isEmpty()) throw new AssertionError("failed: " + failed);
		println("C6000_ARGUMENT_REGISTERS_OK checks=" + checks);
	}

	private Function function(String name) {
		for (int i = 0; i < NAMES.length; i++) if (NAMES[i].equals(name)) return getFunctionAt(toAddr(ENTRIES[i]));
		throw new AssertionError(name);
	}

	/** The signature source and, unless null, the parameter storage in order. */
	private void expect(String name, SourceType source, String storage) {
		Function f = function(name);
		String got = f.getParameters().length == 0 ? "" : java.util.Arrays.stream(f.getParameters())
			.map(Parameter::getVariableStorage).map(Object::toString).collect(Collectors.joining(" "));
		boolean ok = f.getSignatureSource() == source && (storage == null || storage.equals(got));
		println("C6000_ARGUMENT_CASE " + name + (ok ? " PASS " : " FAIL ") + f.getSignatureSource() + " [" + got + "]");
		if (ok) checks++;
		else failed.add(name);
	}
}
