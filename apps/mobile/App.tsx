
import { useState } from 'react';
import { StatusBar } from 'expo-status-bar';
import { StyleSheet, View } from 'react-native';
import {
  SafeAreaProvider,
  SafeAreaView,
} from 'react-native-safe-area-context';

import BottomTabBar, {
  type TabName,
} from './src/navigation/BottomTabBar';

import HomeScreen from './src/screens/HomeScreen';
import ExploreScreen from './src/screens/ExploreScreen';
import CreateScreen from './src/screens/CreateScreen';
import MessagesScreen from './src/screens/MessagesScreen';
import WorldScreen from './src/screens/WorldScreen';

function MainApp() {
  const [activeTab, setActiveTab] = useState<TabName>('Home');

  function renderScreen() {
    switch (activeTab) {
      case 'Home':
        return <HomeScreen />;
      case 'Explore':
        return <ExploreScreen />;
      case 'Create':
        return <CreateScreen />;
      case 'Messages':
        return <MessagesScreen />;
      case 'World':
        return <WorldScreen />;
      default:
        return <HomeScreen />;
    }
  }

  return (
    <SafeAreaView style={styles.safeArea} edges={['top', 'bottom']}>
      <StatusBar style="light" />

      <View style={styles.screen}>
        {renderScreen()}
      </View>

      <BottomTabBar
        activeTab={activeTab}
        onTabPress={setActiveTab}
      />
    </SafeAreaView>
  );
}

export default function App() {
  return (
    <SafeAreaProvider>
      <MainApp />
    </SafeAreaProvider>
  );
}

const styles = StyleSheet.create({
  safeArea: {
    flex: 1,
    backgroundColor: '#070914',
  },
  screen: {
    flex: 1,
  },
});
