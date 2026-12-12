// Module resolve hook for the Node test runner.

/**
resolve redirects verifier/test_unit.js's import of the built bundle to the
source modules, so tests run against the code being changed and don't need a
rebuild.
@param   {string}    specifier
@param   {object}    context
@param   {Function}  next
@returns {Promise<object>}
*/
export async function resolve(specifier, context, next) {
	if (specifier === './coz_all.min.js' && context.parentURL?.endsWith('/verifier/test_unit.js')) {
		return next(new URL('../all/join_all.js', import.meta.url).href, context);
	}
	return next(specifier, context);
}
