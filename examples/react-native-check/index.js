// Entry point of a bare React Native app that runs check.js and shows the result.
// The result is also logged: `adb logcat -s ReactNativeJS` or the Xcode console.
import React, {useEffect, useState} from 'react';
import {AppRegistry, Text} from 'react-native';
import {name as appName} from './app.json';
import {check} from './check';

// A directory the app can write to. On Android the app's data directory; on iOS pass the
// Documents directory of the app.
const DIRECTORY = '/data/data/com.ecpqaicheck';

function App() {
  const [state, setState] = useState('running');
  useEffect(() => {
    check(DIRECTORY)
      .then(result => { console.log(`ECPQAI_CHECK PASS ${result}`); setState(`PASS ${result}`); })
      .catch(error => { console.log(`ECPQAI_CHECK FAIL ${error && (error.status || error.message)}`); setState(`FAIL ${error}`); });
  }, []);
  return <Text style={{marginTop: 80, fontSize: 18}}>{state}</Text>;
}

AppRegistry.registerComponent(appName, () => App);
