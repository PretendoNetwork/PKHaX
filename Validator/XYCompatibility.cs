using PKHeX.Core;

namespace PKHaX {
	// * ORAS can trade/battle with XY, but those games added stuff XY doesnt have like new moves, forms, etc.
	// * Even if a Pokemon is otherwise legal, they cant be handled by XY
	static class XYCompatibility {
		private static readonly SAV6XY XYSave = new SAV6XY(); // * Dummy XY save to check Pokemon against

		public static List<string> GetIssues(PK6 pokemon) {
			// * Checks the held item, species, form, moves, and abilities
			List<string> issues = new List<string>(SaveExtensions.EvaluateCompatibility(XYSave, pokemon));

			// * EvaluateCompatibility doesnt check relearn moves, so we gotta do that here
			ushort[] relearnMoves = {
				pokemon.RelearnMove1,
				pokemon.RelearnMove2,
				pokemon.RelearnMove3,
				pokemon.RelearnMove4
			};

			foreach (ushort move in relearnMoves) {
				if (move > XYSave.MaxMoveID) {
					issues.Add($"Relearn move {move} not in XY");
				}
			}

			return issues;
		}
	}
}
